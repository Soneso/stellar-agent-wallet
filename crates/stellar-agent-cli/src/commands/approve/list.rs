//! `approve list`: shows local approvals and checks protected approvals in the spending window.
//!
//! Expired entries stay in the file until `approve gc`. The list hides them by default and still
//! counts them in `expired_count`.

use clap::Args;
use serde::Serialize;

use stellar_agent_approval_ui::AGENT_REFERENCE_LABEL;
use stellar_agent_core::amount::amount_with_stroops;
use stellar_agent_core::approval::view::format_trustline_limit;
use stellar_agent_core::approval::{ApprovalKind, ApprovalSummaryView, PendingApprovalView};
use stellar_agent_core::envelope::{Envelope, OutputFormat};
use stellar_agent_core::error::WalletError;
use stellar_agent_core::profile::name::shell_word;

use super::common::{
    ExecutionExpiry, approval_now_unix_ms, open_profile_store, store_profile_name,
};
use crate::common::help;
use crate::common::render::{escape_for_terminal, print_success, print_table_error, render_json};

#[derive(Debug, Args)]
#[non_exhaustive]
pub(super) struct ListArgs {
    #[arg(long = "profile", value_name = "NAME", help = help::PROFILE)]
    pub(super) profile: Option<String>,

    #[arg(long, default_value_t = OutputFormat::DEFAULT, value_name = "FORMAT", help = help::OUTPUT)]
    output: OutputFormat,

    /// Also list expired approvals.
    #[arg(long = "include-expired")]
    include_expired: bool,
}

#[derive(Debug, Serialize)]
struct ListRow<'a> {
    #[serde(flatten)]
    view: &'a PendingApprovalView,
    expires_at_utc: String,
    #[serde(flatten)]
    execution: Option<ExecutionExpiry>,
    #[serde(skip_serializing_if = "Option::is_none")]
    business_id: Option<&'a str>,
}

impl<'a> ListRow<'a> {
    fn new(view: &'a PendingApprovalView) -> Self {
        Self {
            view,
            expires_at_utc: stellar_agent_core::timefmt::unix_ms_to_rfc3339(
                view.expires_at_unix_ms,
            ),
            execution: view.execution_expires_at_ms.map(ExecutionExpiry::new),
            business_id: view.agent_reference.as_deref(),
        }
    }
}

#[derive(Debug, Serialize)]
struct ListData<'a> {
    /// Absent when no profile of that name is stored.
    #[serde(skip_serializing_if = "Option::is_none")]
    profile: Option<String>,
    /// False when the command could not check for revocations.
    #[serde(skip_serializing_if = "Option::is_none")]
    revocations_checked: Option<bool>,
    /// Entries that have no known final disposition.
    pending: Vec<ListRow<'a>>,
    /// Consumed, rejected, revoked, and invalidated entries.
    resolved: Vec<ListRow<'a>>,
    /// Counts the hidden entries too.
    expired_count: usize,
}

pub(super) async fn run(args: ListArgs) -> i32 {
    let profile_name = match store_profile_name(args.profile.as_deref()) {
        Ok(name) => name,
        Err(err) => {
            print_error(&err, args.output);
            return 1;
        }
    };
    let opened =
        open_profile_store(&profile_name).and_then(|store| Ok((store, approval_now_unix_ms()?)));
    let (store, now_ms) = match opened {
        Ok(opened) => opened,
        Err(err) => {
            print_error(&err, args.output);
            return 1;
        }
    };

    let mut listed = store.snapshot(now_ms);
    drop(store);
    // Mark the full snapshot so hiding an expired original cannot promote a copy.
    let states = if listed.iter().any(|view| {
        !view.is_tombstone() && (args.include_expired || !view.expired || view.attested)
    }) {
        super::common::approval_states(&profile_name, Some(&mut listed))
            .and_then(|result| result.states)
    } else {
        Ok(Default::default())
    };
    // A consented intent can outlive the waiting period. A shorter use window
    // changes the countdown but does not make the inbox entry collectible.
    for view in &mut listed {
        if view.execution_expires_at_ms.is_some_and(|end| now_ms < end) {
            view.expired = false;
        }
    }
    let expired_count = listed.iter().filter(|v| v.expired).count();
    listed.retain(|view| args.include_expired || !view.expired);
    let mut resolved = Vec::new();
    let mut pending = Vec::new();
    for view in &listed {
        use stellar_agent_network::policy_state::ApprovalState;
        let state = states
            .as_ref()
            .ok()
            .and_then(|states| states.get(&view.approval_nonce));
        if view.is_tombstone()
            || view.revoked
            || view.invalidated_reason.is_some()
            || state == Some(&ApprovalState::Consumed)
        {
            resolved.push(ListRow::new(view));
        } else {
            pending.push(ListRow::new(view));
        }
    }

    tracing::debug!(
        pending_count = pending.len(),
        resolved_count = resolved.len(),
        expired_count,
        "approval list completed"
    );

    let data = ListData {
        profile: super::common::saved_profile_name(profile_name.clone()),
        revocations_checked: states.is_err().then_some(false),
        pending,
        resolved,
        expired_count,
    };
    print_success(&mut std::io::stdout(), data, args.output, |data| {
        let mut table = render_table(data, &profile_name, now_ms, args.include_expired);
        if let Err(error) = &states {
            table.push_str(&format!(
                "\n(revoked approvals are not marked: {})",
                error.code()
            ));
        }
        Ok(table)
    })
}

/// A durable spend and its later inbox tombstone have the same table label.
const SPENT_LABEL: &str = "Spent";

/// Short causes for requests that cannot be sent even before their deadline.
const POLICY_RESIGNED_LABEL: &str = "Rules signed again";
const SIGNER_CHANGED_LABEL: &str = "Signer changed";

/// `store_name` names the store that was read. The command in the note needs it
/// also when no saved profile has that name and `data.profile` is absent.
fn render_table(
    data: &ListData<'_>,
    store_name: &str,
    now_ms: u64,
    include_expired: bool,
) -> String {
    let mut lines = Vec::new();
    if data.pending.is_empty() {
        match &data.profile {
            Some(profile) => lines.push(format!("No pending approvals for profile '{profile}'.")),
            None => lines.push("No pending approvals.".to_owned()),
        }
    } else {
        for row in &data.pending {
            lines.push(render_pending_row(row.view, now_ms));
        }
    }
    if !data.resolved.is_empty() {
        lines.push(String::new());
        lines.push("Resolved".to_owned());
        for row in &data.resolved {
            let view = row.view;
            use stellar_agent_core::approval::inspection::InspectionReason;
            if view.is_tombstone() {
                lines.push(render_pending_row(view, now_ms));
                continue;
            }
            let label = match view.invalidated_reason {
                Some(InspectionReason::PolicyResigned) => POLICY_RESIGNED_LABEL,
                Some(InspectionReason::EnrolledSignerMismatch) => SIGNER_CHANGED_LABEL,
                _ if view.revoked => "Revoked",
                _ => SPENT_LABEL,
            };
            lines.push(render_row(view, label, None));
        }
    }
    if !include_expired && data.expired_count > 0 {
        lines.push(format!(
            "({} expired entr{} not shown; run `stellar-agent approve gc --profile {}` to clear)",
            data.expired_count,
            if data.expired_count == 1 { "y" } else { "ies" },
            shell_word(store_name)
        ));
    }
    lines.join("\n")
}

fn print_error(err: &WalletError, format: OutputFormat) {
    match format {
        OutputFormat::Table => {
            print_table_error(err.code(), &escape_for_terminal(&err.message()));
        }
        _ => render_json(&Envelope::<()>::err(err)),
    }
}

/// Renders one table row.
///
/// Every stored text passes through [`escape_for_terminal`]. Summary values are untrusted request
/// data and the reason comes from the policy, so neither may control the terminal.
/// `now_ms` must be the time of the snapshot, or the row can contradict `view.expired`.
fn render_pending_row(view: &PendingApprovalView, now_ms: u64) -> String {
    // Inconsistent entries name the original kind in words, spent entries use the label of the
    // pages. All others keep the kind name of the JSON output.
    let kind = match &view.summary {
        ApprovalSummaryView::Inconsistent {
            original_kind_name, ..
        } => ApprovalKind::shown_name(original_kind_name),
        ApprovalSummaryView::Consumed { .. } => SPENT_LABEL,
        _ => view.kind_name,
    };
    let (end, expired) = match view.execution_expires_at_ms {
        Some(end) => (end, now_ms >= end),
        None => (view.expires_at_unix_ms, view.expired),
    };
    let mut expiry = if expired {
        "(expired)".to_owned()
    } else {
        format!("(expires in {})", format_expires_in(end, now_ms))
    };
    if view.attested {
        expiry.insert_str(0, "approved  ");
    }
    render_row(view, kind, Some(expiry))
}

fn render_row(view: &PendingApprovalView, kind: &str, expiry: Option<String>) -> String {
    let nonce = escape_for_terminal(&view.approval_nonce);
    let kind = escape_for_terminal(kind);
    let summary = escape_for_terminal(&render_summary_line(view));
    let reason = view
        .reason
        .as_deref()
        .map(|reason| format!("  reason: {}", escape_for_terminal(reason)))
        .unwrap_or_default();
    let mut row = format!("{nonce}  {kind:<KIND_COLUMN_WIDTH$}  {summary}{reason}");
    if let Some(reference) = &view.agent_reference {
        row.push_str(&format!(
            "  {AGENT_REFERENCE_LABEL}: \"{}\"",
            escape_for_terminal(reference).replace('"', "\\\"")
        ));
    }
    if let Some(expiry) = expiry {
        row.push_str("  ");
        row.push_str(&expiry);
    }
    row
}

/// Width of the kind column, in characters. It is wider than the longest kind name (22).
const KIND_COLUMN_WIDTH: usize = 24;

fn base_account_note(base: Option<&str>) -> String {
    base.map(|base| format!(" (base account {base})"))
        .unwrap_or_default()
}

/// Renders the summary of one entry. The caller escapes the result.
fn render_summary_line(view: &PendingApprovalView) -> String {
    match &view.summary {
        ApprovalSummaryView::Payment {
            source,
            to,
            to_base,
            amount_stroops,
            asset,
            dest_asset: Some(dest_asset),
            dest_amount_stroops: Some(dest_amount),
            memo,
            ..
        } => format!(
            "pay up to {} of {asset} from {source} to {to}{}, who receives at least {} of {dest_asset}, memo {}",
            amount_with_stroops(i128::from(*amount_stroops), asset),
            base_account_note(to_base.as_deref()),
            amount_with_stroops(i128::from(*dest_amount), dest_asset),
            memo.display()
        ),
        ApprovalSummaryView::Payment {
            source,
            to,
            to_base,
            amount_stroops,
            asset,
            memo,
            ..
        } => format!(
            "pay {} of {asset} from {source} to {to}{}, memo {}",
            amount_with_stroops(i128::from(*amount_stroops), asset),
            base_account_note(to_base.as_deref()),
            memo.display()
        ),
        ApprovalSummaryView::Trustline {
            holder,
            asset_code,
            asset_issuer,
            limit_stroops,
            memo,
            ..
        } => {
            let issuer = stellar_agent_core::approval::store::redact_g_strkey(asset_issuer);
            let limit = format_trustline_limit(*limit_stroops, asset_code);
            format!(
                "trustline {asset_code}:{issuer} limit {limit} for {holder}, memo {}",
                memo.display()
            )
        }
        ApprovalSummaryView::Claim {
            balance_id_strkey,
            memo,
            ..
        } => format!("claim {balance_id_strkey}, memo {}", memo.display()),
        ApprovalSummaryView::Inconsistent {
            original_kind_name, ..
        } => format!(
            "inconsistent {}: cannot be approved",
            ApprovalKind::shown_name(original_kind_name)
        ),
        ApprovalSummaryView::SignWithPasskey {
            smart_account_redacted,
            rp_id,
            ..
        } => format!("sign for {smart_account_redacted} (rp_id={rp_id})"),
        ApprovalSummaryView::RegisterPasskey {
            smart_account_redacted,
            rp_id,
            ..
        } => format!("register passkey for {smart_account_redacted} (rp_id={rp_id})"),
        ApprovalSummaryView::ToolsetFirstInvokeGate {
            toolset_name,
            install_id,
            package_version,
            package_shasum_short,
            capability,
            destination,
            destination_base,
            ..
        } => format!(
            "toolset '{toolset_name}' {package_version} ({package_shasum_short}, install {install_id}) requests {capability} to {destination}{}",
            base_account_note(destination_base.as_deref())
        ),
        ApprovalSummaryView::TrustlineClawbackOptIn {
            code, asset_issuer, ..
        } => format!("clawback opt-in for {code}:{asset_issuer}"),
        ApprovalSummaryView::RuleProposal {
            smart_account_redacted,
            summary_line,
            ..
        } => format!("{summary_line} on {smart_account_redacted}"),
        ApprovalSummaryView::MppCharge {
            amount,
            currency,
            payer_redacted,
            recipient_redacted,
            ..
        } => format!(
            "authorize {amount} base units {currency} from {payer_redacted} to {recipient_redacted}"
        ),
        ApprovalSummaryView::X402Payment {
            payee,
            amount,
            asset,
            ..
        } => format!("x402 payment of {amount} base units of {asset} to {payee}"),
        ApprovalSummaryView::Rejected { original_kind_name } => {
            format!(
                "rejected ({})",
                ApprovalKind::shown_name(original_kind_name)
            )
        }
        // The digest of an x402 payment is no transaction hash.
        ApprovalSummaryView::Consumed {
            original_kind_name,
            tx_hash_redacted,
            outcome,
        } if original_kind_name == "X402Payment" => format!(
            "spent ({}), payment digest {tx_hash_redacted}, outcome {outcome}",
            ApprovalKind::shown_name(original_kind_name)
        ),
        // Written before the install sends anything, so there is no transaction hash.
        ApprovalSummaryView::Consumed {
            original_kind_name,
            tx_hash_redacted,
            outcome,
        } if original_kind_name == "RuleProposalSimulated" => format!(
            "spent ({}), proposal digest {tx_hash_redacted}, outcome {outcome}",
            ApprovalKind::shown_name(original_kind_name)
        ),
        // An MPP tombstone holds the subject digest of the approval, written
        // before the charge is signed.
        ApprovalSummaryView::Consumed {
            original_kind_name,
            tx_hash_redacted,
            outcome,
        } if original_kind_name == "MppChargeSimulated" => format!(
            "spent ({}), charge digest {tx_hash_redacted}, outcome {outcome}",
            ApprovalKind::shown_name(original_kind_name)
        ),
        ApprovalSummaryView::Consumed {
            original_kind_name,
            tx_hash_redacted,
            outcome,
        } => format!(
            "spent ({}) on {tx_hash_redacted}, outcome {outcome}",
            ApprovalKind::shown_name(original_kind_name)
        ),
        _ => format!("({} entry)", view.kind_name),
    }
}

fn format_expires_in(expires_at_unix_ms: u64, reference_unix_ms: u64) -> String {
    let remaining_ms = expires_at_unix_ms.saturating_sub(reference_unix_ms);
    let total_secs = remaining_ms / 1_000;
    let minutes = total_secs / 60;
    let seconds = total_secs % 60;
    if minutes > 0 {
        format!("{minutes}m{seconds:02}s")
    } else {
        format!("{seconds}s")
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only; panics acceptable in unit tests"
    )]

    const SOURCE_G: &str = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";
    const DEST_G: &str = "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL";
    const USDC_ISSUER_G: &str = "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5";
    /// A lifetime that a row shows as `expires in 1m00s`.
    const ONE_MINUTE_MS: u64 = 60_000;

    use serial_test::serial;
    use stellar_agent_core::approval::{
        DEFAULT_TTL_MS, PendingApproval, PendingApprovalStore, fixtures,
        process_uid_for_attestation,
    };
    use stellar_agent_core::profile::schema::default_approval_dir;
    use stellar_agent_test_support::StellarAgentHomeGuard;
    use tempfile::TempDir;

    use super::*;
    use crate::common::render::take_rendered_raw_for_test;

    fn uid() -> String {
        process_uid_for_attestation().expect("UID available on test host")
    }

    fn make_payment_entry(ttl_ms: u64) -> PendingApproval {
        fixtures::payment_pending(
            SOURCE_G,
            DEST_G,
            "XLM",
            1_000_000,
            Some("hi"),
            100,
            1,
            uid(),
            ttl_ms,
        )
    }

    // ── format_expires_in ────────────────────────────────────────────────────

    #[test]
    fn format_expires_in_seconds_only() {
        assert_eq!(format_expires_in(10_000, 5_000), "5s");
    }

    #[test]
    fn format_expires_in_minutes_and_seconds() {
        assert_eq!(format_expires_in(125_000, 5_000), "2m00s");
    }

    #[test]
    fn format_expires_in_saturates_on_already_past_reference() {
        assert_eq!(format_expires_in(1_000, 5_000), "0s");
    }

    // ── run(): JSON shape, empty + populated ─────────────────────────────────

    #[tokio::test]
    #[serial]
    async fn list_run_empty_store_yields_empty_pending_and_exit_0() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home_guard = StellarAgentHomeGuard::new(home.path());
        let _env_guard = stellar_agent_test_support::ProfileEnvVarGuard::cleared();
        let dir = default_approval_dir().unwrap();
        assert_eq!(dir, home.path().join("approvals"));
        let path = super::super::common::approval_store_path("default").unwrap();
        assert!(!path.exists());

        let args = ListArgs {
            profile: None,
            output: OutputFormat::Json,
            include_expired: false,
        };
        crate::common::render::take_rendered_for_test();
        let code = run(args).await;
        assert_eq!(code, 0, "list on a not-yet-existing store must succeed");
        let rendered = crate::common::render::take_rendered_for_test();
        assert_eq!(rendered.len(), 1);
        assert_eq!(rendered[0]["data"]["pending"], serde_json::json!([]));
        assert_eq!(rendered[0]["data"]["resolved"], serde_json::json!([]));
        assert_eq!(rendered[0]["data"]["expired_count"], 0);

        // An unreadable clock refuses through the format-aware error renderer.
        let clock = stellar_agent_core::timefmt::test_clock::install(std::sync::Arc::new(
            stellar_agent_core::timefmt::MockClock::new(|| {
                Err(
                    stellar_agent_core::wallet::WalletLifecycleError::ClockError {
                        detail: "system clock is before UNIX_EPOCH".to_owned(),
                        source: None,
                    },
                )
            }),
        ));
        let args = ListArgs {
            profile: None,
            output: OutputFormat::Json,
            include_expired: false,
        };
        assert_eq!(run(args).await, 1);
        drop(clock);
        let rendered = crate::common::render::take_rendered_for_test();
        assert_eq!(rendered.len(), 1);
        assert_eq!(rendered[0]["error"]["code"], "approval.clock_error");

        let args = ListArgs {
            profile: Some("../escape".to_owned()),
            output: OutputFormat::Table,
            include_expired: false,
        };
        assert_eq!(run(args).await, 1);
        let rendered = take_rendered_raw_for_test();
        assert_eq!(rendered.len(), 1);
        assert!(
            rendered[0].starts_with("Error: validation.config_invalid — "),
            "{rendered:?}"
        );
    }

    #[tokio::test]
    #[serial]
    async fn list_refuses_an_unknown_profile() {
        super::super::common::assert_unknown_profile_refused(async |profile| {
            run(ListArgs {
                profile,
                output: OutputFormat::Json,
                include_expired: false,
            })
            .await
        })
        .await;
    }

    #[tokio::test]
    #[serial]
    async fn list_works_with_a_profile_that_does_not_load() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home_guard = StellarAgentHomeGuard::new(home.path());
        let _env_guard = stellar_agent_test_support::ProfileEnvVarGuard::cleared();
        crate::common::refusal_log_fixture::write_malformed_default_profile(home.path());

        crate::common::render::take_rendered_for_test();
        let code = run(ListArgs {
            profile: Some("default".to_owned()),
            output: OutputFormat::Json,
            include_expired: false,
        })
        .await;
        assert_eq!(code, 0);
        let rendered = crate::common::render::take_rendered_for_test();
        assert_eq!(rendered.len(), 1);
        assert_eq!(rendered[0]["ok"], true);
        assert_eq!(rendered[0]["data"]["profile"], "default");
    }

    #[tokio::test]
    #[serial]
    async fn list_does_not_refuse_what_it_cannot_inspect() {
        let args = || ListArgs {
            profile: Some("unsaved".to_owned()),
            output: OutputFormat::Json,
            include_expired: false,
        };
        {
            let fixture = crate::common::refusal_fixture::RefusalFixture::new();
            std::fs::write(fixture.sandbox.path().join("profiles"), "").unwrap();
            assert_eq!(run(args()).await, 0);
        }
        #[cfg(unix)]
        {
            let fixture = crate::common::refusal_fixture::RefusalFixture::new();
            std::fs::write(default_approval_dir().unwrap(), "").unwrap();
            assert_eq!(run(args()).await, 1);
            fixture.assert_refusal(Some("approval.store_open_failed"), &[]);
        }
    }

    #[tokio::test]
    #[serial(clock)]
    #[serial]
    async fn list_marks_revoked_approvals_and_reports_an_unreadable_window() {
        use super::super::revoke::tests::Fixture;
        use stellar_agent_approval_ui::decision::RevocationAccess;
        use stellar_agent_core::timefmt::{MockClock, test_clock};

        for (consented, used) in [(false, false), (true, false), (true, true)] {
            let mut f = Fixture::new();
            if consented {
                f.consent();
            }
            if used {
                f.store
                    .mint_authorization(f.core.profile(), &f.mint())
                    .unwrap();
            }
            let profile = Some(f.core.name().to_owned());
            let nonce = &f.entry.approval_nonce;
            f.access()
                .revoke(nonce, stellar_agent_core::approval::Surface::Cli, None)
                .unwrap();
            let list = async |output, include_expired| {
                take_rendered_raw_for_test();
                assert_eq!(
                    run(ListArgs {
                        profile: profile.clone(),
                        output,
                        include_expired
                    })
                    .await,
                    0
                );
                take_rendered_raw_for_test().pop().unwrap()
            };
            for expired in [false, true] {
                let expiry = f.entry.expires_at_unix_ms;
                let _clock = expired.then(|| {
                    test_clock::install(std::sync::Arc::new(MockClock::new(move || Ok(expiry))))
                });
                let value: serde_json::Value =
                    serde_json::from_str(&list(OutputFormat::Json, expired).await).unwrap();
                let data = &value["data"];
                assert_eq!(data["pending"], serde_json::json!([]), "{value}");
                assert!(data.get("revocations_checked").is_none());
                let row = &data["resolved"][0];
                assert_eq!(row["approval_nonce"], *nonce);
                assert_eq!(
                    row.get("revoked"),
                    (!used).then_some(&serde_json::Value::Bool(true))
                );
                assert!(row.get("invalidated_reason").is_none());
                assert_eq!(row["attested"], consented);
                assert_eq!(row["expired"], expired);
                let table = list(OutputFormat::Table, expired).await;
                let label = if used { "Spent" } else { "Revoked" };
                assert!(
                    table.contains(&format!("Resolved\n{nonce}  {label}")),
                    "{table}"
                );
                assert!(!table.contains("expires in"), "{table}");
                assert!(!table.contains("(expired)"), "{table}");
            }
            let key = &f.core.profile().policy_window_state_key_id;
            let lock = || {
                stellar_agent_test_support::keyring_mock::inject_error(
                    &key.service,
                    &key.account,
                    keyring_core::Error::NoStorageAccess(Box::new(std::io::Error::other("locked"))),
                )
                .unwrap()
            };
            lock();
            let value: serde_json::Value =
                serde_json::from_str(&list(OutputFormat::Json, false).await).unwrap();
            assert_eq!(value["data"]["revocations_checked"], false, "{value}");
            assert_eq!(value["data"]["pending"][0]["approval_nonce"], *nonce);
            lock();
            let table = list(OutputFormat::Table, false).await;
            assert!(
                table
                    .ends_with("(revoked approvals are not marked: submission.record_unavailable)"),
                "{table}"
            );

            if !consented {
                // A file edit can copy a nonce that the store refuses to insert twice.
                let expiry = f.entry.expires_at_unix_ms;
                let _clock =
                    test_clock::install(std::sync::Arc::new(MockClock::new(move || Ok(expiry))));
                let mut copy = f.entry.clone();
                copy.expires_at_unix_ms += ONE_MINUTE_MS;
                super::super::status::tests::write_entries(
                    &f.core.store_path(),
                    &[f.entry.clone(), copy],
                );
                let value: serde_json::Value =
                    serde_json::from_str(&list(OutputFormat::Json, false).await).unwrap();
                let data = &value["data"];
                assert_eq!(data["expired_count"], 1, "{value}");
                assert_eq!(data["resolved"], serde_json::json!([]));
                let copy = &data["pending"][0];
                assert_eq!(copy["approval_nonce"], *nonce);
                for field in [
                    "business_id",
                    "revoked",
                    "invalidated_reason",
                    "execution_expires_at_ms",
                ] {
                    assert!(copy.get(field).is_none(), "{field}: {copy}");
                }
            }
        }
    }

    #[tokio::test]
    #[serial]
    async fn list_run_populated_store_separates_pending_from_tombstones() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home_guard = StellarAgentHomeGuard::new(home.path());
        let dir = default_approval_dir().unwrap();
        assert_eq!(dir, home.path().join("approvals"));
        let profile = "__stellar_agent_approve_test_list_populated";
        let path = dir.join(format!("{profile}.toml"));

        let now_ms = stellar_agent_core::timefmt::now_unix_ms().unwrap();
        let pending_nonce;
        let rejected_nonce;
        let consumed_nonce;
        {
            let mut store = PendingApprovalStore::open(path.clone()).unwrap();
            let pending_entry = make_payment_entry(DEFAULT_TTL_MS);
            pending_nonce = pending_entry.approval_nonce.clone();
            store.insert(pending_entry, now_ms).unwrap();

            let rejected_source = make_payment_entry(DEFAULT_TTL_MS);
            rejected_nonce = rejected_source.approval_nonce.clone();
            store.insert(rejected_source, now_ms).unwrap();
            store
                .reject(&rejected_nonce, now_ms, DEFAULT_TTL_MS)
                .unwrap();

            let consumed_source = make_payment_entry(DEFAULT_TTL_MS);
            consumed_nonce = consumed_source.approval_nonce.clone();
            store.insert(consumed_source, now_ms).unwrap();
            store
                .consume(
                    &consumed_nonce,
                    &"ab".repeat(32),
                    stellar_agent_core::approval::ConsumedOutcome::Confirmed,
                )
                .unwrap();
        } // lock released

        let args = ListArgs {
            profile: Some(profile.to_owned()),
            output: OutputFormat::Json,
            include_expired: false,
        };
        crate::common::render::take_rendered_for_test();
        let code = run(args).await;
        assert_eq!(code, 0);

        let rendered = crate::common::render::take_rendered_for_test();
        assert_eq!(rendered.len(), 1);
        let data = &rendered[0]["data"];
        let pending = data["pending"].as_array().unwrap();
        assert!(
            data["resolved"].is_array(),
            "expected resolved array: {data}"
        );
        let resolved = data["resolved"].as_array().unwrap();
        assert_eq!(data["revocations_checked"], false, "missing profile");
        assert!(resolved.iter().all(|row| row.get("revoked").is_none()));
        assert_eq!(pending.len(), 1, "only non-tombstone in pending: {data}");
        assert_eq!(pending[0]["approval_nonce"], pending_nonce);
        assert_eq!(pending[0]["kind_name"], "PaymentSimulated");
        assert_eq!(resolved.len(), 2, "tombstones live in resolved: {data}");
        assert!(
            resolved
                .iter()
                .any(|v| v["approval_nonce"] == rejected_nonce && v["kind_name"] == "Rejected")
        );
        assert!(
            resolved
                .iter()
                .any(|v| v["approval_nonce"] == consumed_nonce && v["kind_name"] == "Consumed")
        );
        assert_eq!(data["expired_count"], 0);

        let standard = stellar_agent_core::profile::Profile::builder_testnet_named(
            profile, "list", SOURCE_G, "nonce", profile,
        )
        .build();
        stellar_agent_core::profile::loader::save_to_dir(
            profile,
            &standard,
            &home.path().join("profiles"),
        )
        .unwrap();
        let trace = home.path().join("trace");
        let _trace = stellar_agent_test_support::env_guard::ScopedEnvVar::new(
            "STELLAR_AGENT_TEST_INIT_TRACE",
            Some(trace.as_os_str()),
        );
        assert_eq!(
            run(ListArgs {
                profile: Some(profile.into()),
                output: OutputFormat::Json,
                include_expired: false
            })
            .await,
            0
        );
        let rendered = crate::common::render::take_rendered_for_test();
        assert!(rendered[0]["data"].get("revocations_checked").is_none());
        assert_eq!(rendered[0]["data"]["pending"], data["pending"]);
        assert!(!trace.exists(), "a standard list needs no keyring");
    }

    #[tokio::test]
    #[serial]
    async fn list_run_excludes_expired_unless_include_expired() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home_guard = StellarAgentHomeGuard::new(home.path());
        let dir = default_approval_dir().unwrap();
        assert_eq!(dir, home.path().join("approvals"));
        let profile = "__stellar_agent_approve_test_list_expired_filter";
        let path = dir.join(format!("{profile}.toml"));

        let now_ms = stellar_agent_core::timefmt::now_unix_ms().unwrap();
        {
            let mut store = PendingApprovalStore::open(path.clone()).unwrap();
            store.insert(make_payment_entry(1), now_ms).unwrap(); // TTL=1ms
            let consumed_entry = make_payment_entry(1);
            let consumed_nonce = consumed_entry.approval_nonce.clone();
            store.insert(consumed_entry, now_ms).unwrap();
            store
                .consume(
                    &consumed_nonce,
                    &"cd".repeat(32),
                    stellar_agent_core::approval::ConsumedOutcome::Confirmed,
                )
                .unwrap();
        }
        std::thread::sleep(std::time::Duration::from_millis(5));

        crate::common::render::take_rendered_for_test();
        let args_default = ListArgs {
            profile: Some(profile.to_owned()),
            output: OutputFormat::Json,
            include_expired: false,
        };
        assert_eq!(run(args_default).await, 0);
        let default_rendered = crate::common::render::take_rendered_for_test();
        assert_eq!(
            default_rendered[0]["data"]["pending"],
            serde_json::json!([])
        );
        assert_eq!(
            default_rendered[0]["data"]["resolved"],
            serde_json::json!([])
        );
        assert_eq!(default_rendered[0]["data"]["expired_count"], 2);

        let args_include = ListArgs {
            profile: Some(profile.to_owned()),
            output: OutputFormat::Json,
            include_expired: true,
        };
        assert_eq!(run(args_include).await, 0);
        let included_rendered = crate::common::render::take_rendered_for_test();
        assert_eq!(
            included_rendered[0]["data"]["pending"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            included_rendered[0]["data"]["resolved"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(included_rendered[0]["data"]["expired_count"], 2);
    }

    #[tokio::test]
    #[serial]
    async fn list_run_table_forwards_include_expired() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home_guard = StellarAgentHomeGuard::new(home.path());
        let profile = "__stellar_agent_approve_test_list_table";
        let path = default_approval_dir()
            .unwrap()
            .join(format!("{profile}.toml"));
        const CREATED_MS: u64 = 1_700_000_000_000;
        const TTL_MS: u64 = 1_000;
        let pending_nonce;
        let rejected_nonce;
        {
            let mut store = PendingApprovalStore::open(path).unwrap();
            let pending = make_timed_payment(CREATED_MS, TTL_MS);
            pending_nonce = pending.approval_nonce.clone();
            store.insert(pending, CREATED_MS).unwrap();
            let rejected = make_timed_payment(CREATED_MS, TTL_MS);
            rejected_nonce = rejected.approval_nonce.clone();
            store.insert(rejected, CREATED_MS).unwrap();
            assert!(store.reject(&rejected_nonce, CREATED_MS, TTL_MS).unwrap());
        }

        for (include_expired, expected) in [
            (
                false,
                "No pending approvals.\n(2 expired entries not shown; run `stellar-agent approve gc --profile __stellar_agent_approve_test_list_table` to clear)"
                    .to_owned(),
            ),
            (
                true,
                format!(
                    "{pending_nonce}  {:<24}  pay 0.1 XLM (1000000 stroops) of XLM from {SOURCE_G} to {DEST_G}, memo text \"hi\"  (expired)\n\nResolved\n{rejected_nonce}  {:<24}  rejected (payment)  (expired)\n(revoked approvals are not marked: validation.profile_not_found)",
                    "PaymentSimulated", "Rejected"
                ),
            ),
        ] {
            take_rendered_raw_for_test();
            let code = run(ListArgs {
                profile: Some(profile.to_owned()),
                output: OutputFormat::Table,
                include_expired,
            })
            .await;
            assert_eq!(code, 0, "include_expired={include_expired}");
            assert_eq!(
                take_rendered_raw_for_test(),
                [expected],
                "include_expired={include_expired}"
            );
        }
    }

    #[test]
    fn render_table_places_tombstones_under_resolved_heading() {
        let dir = TempDir::new().unwrap();
        let mut store = PendingApprovalStore::open(dir.path().join("default.toml")).unwrap();
        let pending_entry = make_payment_entry(DEFAULT_TTL_MS);
        let now_ms = pending_entry.created_at_unix_ms;
        store.insert(pending_entry, now_ms).unwrap();
        let pending_view = store.snapshot(now_ms).remove(0);
        let (consumed_view, _) = consumed_view(make_payment_entry(DEFAULT_TTL_MS));
        let rejected_dir = TempDir::new().unwrap();
        let mut rejected_store =
            PendingApprovalStore::open(rejected_dir.path().join("default.toml")).unwrap();
        let rejected_entry = make_payment_entry(DEFAULT_TTL_MS);
        let rejected_nonce = rejected_entry.approval_nonce.clone();
        rejected_store.insert(rejected_entry, now_ms).unwrap();
        rejected_store
            .reject(&rejected_nonce, now_ms, DEFAULT_TTL_MS)
            .unwrap();
        let rejected_view = rejected_store.snapshot(now_ms).remove(0);

        let pending_only = render_table(
            &ListData {
                revocations_checked: None,
                profile: Some("default".to_owned()),
                pending: vec![ListRow::new(&pending_view)],
                resolved: vec![],
                expired_count: 0,
            },
            "default",
            now_ms,
            false,
        );
        assert!(!pending_only.contains("Resolved"), "{pending_only}");

        let both = render_table(
            &ListData {
                revocations_checked: None,
                profile: Some("default".to_owned()),
                pending: vec![ListRow::new(&pending_view)],
                resolved: vec![ListRow::new(&consumed_view), ListRow::new(&rejected_view)],
                expired_count: 0,
            },
            "default",
            now_ms,
            false,
        );
        assert!(
            both.contains("\n\nResolved\n"),
            "expected Resolved section heading: {both}"
        );
        let (before, after) = both.split_once("\n\nResolved\n").unwrap();
        assert!(before.contains("PaymentSimulated"), "{before}");
        assert!(!before.contains("spent (payment)"), "{before}");
        assert!(!before.contains("rejected (payment)"), "{before}");
        assert!(after.contains("spent (payment)"), "{after}");
        assert!(after.contains("rejected (payment)"), "{after}");

        let resolved_only = render_table(
            &ListData {
                revocations_checked: None,
                profile: Some("default".to_owned()),
                pending: vec![],
                resolved: vec![ListRow::new(&consumed_view)],
                expired_count: 1,
            },
            "default",
            now_ms,
            false,
        );
        assert!(
            resolved_only.starts_with("No pending approvals for profile 'default'."),
            "{resolved_only}"
        );
        assert!(resolved_only.contains("\n\nResolved\n"), "{resolved_only}");
        assert!(
            resolved_only.contains("(1 expired entry not shown; run `stellar-agent approve gc --profile default` to clear)"),
            "{resolved_only}"
        );

        let unsaved_plural = render_table(
            &ListData {
                revocations_checked: None,
                profile: None,
                pending: vec![],
                resolved: vec![],
                expired_count: 2,
            },
            stellar_agent_test_support::command_text::NAME_TO_QUOTE,
            now_ms,
            false,
        );
        assert!(
            unsaved_plural.starts_with("No pending approvals.\n"),
            "{unsaved_plural}"
        );
        assert!(
            unsaved_plural.contains(
                r#"(2 expired entries not shown; run `stellar-agent approve gc --profile 'it'"'"'s mine'` to clear)"#
            ),
            "{unsaved_plural}"
        );
    }

    fn make_timed_payment(created_ms: u64, ttl_ms: u64) -> PendingApproval {
        let mut entry = make_payment_entry(ttl_ms);
        entry.created_at_unix_ms = created_ms;
        entry.expires_at_unix_ms = created_ms + ttl_ms;
        entry
    }

    #[test]
    fn list_shows_the_agent_reference_only_on_the_linked_payment() {
        const NOW: u64 = 1_700_000_000_000;
        let mut payments = [None, Some("invoice\"42")].map(|reference| {
            let entry = make_timed_payment(NOW, ONE_MINUTE_MS);
            let mut view = PendingApprovalView::from_entry(&entry, NOW);
            view.agent_reference = reference.map(str::to_owned);
            view
        });
        for revoked in [false, true] {
            for view in &mut payments {
                view.revoked = revoked;
            }
            let mut data = ListData {
                profile: None,
                revocations_checked: None,
                pending: vec![],
                resolved: vec![],
                expired_count: 0,
            };
            let (section, rows) = if revoked {
                ("resolved", &mut data.resolved)
            } else {
                ("pending", &mut data.pending)
            };
            rows.extend(payments.iter().map(ListRow::new));
            let table = render_table(&data, "default", NOW, false);
            let json = serde_json::to_value(&data).unwrap();
            for (index, view) in payments.iter().enumerate() {
                let row = &json[section][index];
                assert_eq!(row["approval_nonce"], view.approval_nonce);
                assert_eq!(row["expires_at_utc"], "2023-11-14T22:14:20Z");
                assert!(row.get("execution_expires_at_ms").is_none());
                assert!(row.get("execution_expires_at_utc").is_none());
                let line = table
                    .lines()
                    .find(|line| line.starts_with(&view.approval_nonce))
                    .unwrap();
                if let Some(reference) = &view.agent_reference {
                    assert_eq!(row["business_id"], reference.as_str());
                    let suffix = if revoked { "" } else { "  (expires in 1m00s)" };
                    assert!(
                        line.ends_with(&format!(
                            r#"  Reference from the agent: "invoice\"42"{suffix}"#
                        )),
                        "{line}"
                    );
                } else {
                    assert!(row.get("business_id").is_none());
                    assert!(!line.contains(AGENT_REFERENCE_LABEL));
                    assert!(!line.contains("invoice"));
                }
            }
        }
    }

    #[test]
    fn render_table_and_rows_format_expired_and_live_expiry_cells() {
        const CREATED_MS: u64 = 1_700_000_000_000;
        const LIVE_TTL_MS: u64 = 10 * 60 * 1_000;
        const EXPIRED_TTL_MS: u64 = 60 * 1_000;
        const NOW_MS: u64 = CREATED_MS + 9 * 60 * 1_000;

        let pending_view = |ttl_ms: u64| -> PendingApprovalView {
            let dir = TempDir::new().unwrap();
            let mut store = PendingApprovalStore::open(dir.path().join("default.toml")).unwrap();
            store
                .insert(make_timed_payment(CREATED_MS, ttl_ms), CREATED_MS)
                .unwrap();
            store.snapshot(NOW_MS).remove(0)
        };
        let consumed_at = |ttl_ms: u64| -> (PendingApprovalView, String) {
            let dir = TempDir::new().unwrap();
            let mut store = PendingApprovalStore::open(dir.path().join("default.toml")).unwrap();
            let entry = make_timed_payment(CREATED_MS, ttl_ms);
            let nonce = entry.approval_nonce.clone();
            store.insert(entry, CREATED_MS).unwrap();
            assert!(
                store
                    .consume(
                        &nonce,
                        &"ab".repeat(32),
                        stellar_agent_core::approval::ConsumedOutcome::Confirmed,
                    )
                    .unwrap()
            );
            let view = store.snapshot(NOW_MS).remove(0);
            let ApprovalSummaryView::Consumed {
                tx_hash_redacted, ..
            } = &view.summary
            else {
                panic!("{:?}", view.summary);
            };
            let redacted = tx_hash_redacted.clone();
            (view, redacted)
        };
        let rejected_at = |ttl_ms: u64| -> PendingApprovalView {
            let dir = TempDir::new().unwrap();
            let mut store = PendingApprovalStore::open(dir.path().join("default.toml")).unwrap();
            let entry = make_timed_payment(CREATED_MS, ttl_ms);
            let nonce = entry.approval_nonce.clone();
            store.insert(entry, CREATED_MS).unwrap();
            assert!(store.reject(&nonce, CREATED_MS, ttl_ms).unwrap());
            store.snapshot(NOW_MS).remove(0)
        };

        let live_pending = pending_view(LIVE_TTL_MS);
        let expired_pending = pending_view(EXPIRED_TTL_MS);
        let mut approved = live_pending.clone();
        approved.attested = true;
        approved.execution_expires_at_ms = Some(NOW_MS);
        for (now, suffix) in [
            (NOW_MS - ONE_MINUTE_MS, "approved  (expires in 1m00s)"),
            (NOW_MS, "approved  (expired)"),
        ] {
            let line = render_pending_row(&approved, now);
            assert!(line.ends_with(suffix), "{line}");
            let row = serde_json::to_value(ListRow::new(&approved)).unwrap();
            assert_eq!(row["execution_expires_at_ms"], NOW_MS);
            assert_eq!(row["execution_expires_at_utc"], "2023-11-14T22:22:20Z");
            assert_eq!(row["expires_at_unix_ms"], CREATED_MS + LIVE_TTL_MS);
        }

        let mut extended = expired_pending.clone();
        extended.attested = true;
        extended.execution_expires_at_ms = Some(NOW_MS + ONE_MINUTE_MS);
        assert!(render_pending_row(&extended, NOW_MS).ends_with("approved  (expires in 1m00s)"));

        let (live_consumed, live_tx_redacted) = consumed_at(LIVE_TTL_MS);
        let (expired_consumed, expired_tx_redacted) = consumed_at(EXPIRED_TTL_MS);
        let live_rejected = rejected_at(LIVE_TTL_MS);
        let expired_rejected = rejected_at(EXPIRED_TTL_MS);

        assert!(!live_pending.expired);
        assert!(expired_pending.expired);
        assert!(!live_consumed.expired);
        assert!(expired_consumed.expired);
        assert!(!live_rejected.expired);
        assert!(expired_rejected.expired);

        let expected_live_pending = format!(
            "{}  {:<KIND_COLUMN_WIDTH$}  pay 0.1 XLM (1000000 stroops) of XLM from {SOURCE_G} to {DEST_G}, memo text \"hi\"  (expires in 1m00s)",
            live_pending.approval_nonce, "PaymentSimulated"
        );
        let expected_expired_pending = format!(
            "{}  {:<KIND_COLUMN_WIDTH$}  pay 0.1 XLM (1000000 stroops) of XLM from {SOURCE_G} to {DEST_G}, memo text \"hi\"  (expired)",
            expired_pending.approval_nonce, "PaymentSimulated"
        );
        let expected_live_consumed = format!(
            "{}  {:<KIND_COLUMN_WIDTH$}  spent (payment) on {live_tx_redacted}, outcome confirmed  (expires in 1m00s)",
            live_consumed.approval_nonce, "Spent"
        );
        let expected_expired_consumed = format!(
            "{}  {:<KIND_COLUMN_WIDTH$}  spent (payment) on {expired_tx_redacted}, outcome confirmed  (expired)",
            expired_consumed.approval_nonce, "Spent"
        );
        let expected_live_rejected = format!(
            "{}  {:<KIND_COLUMN_WIDTH$}  rejected (payment)  (expires in 1m00s)",
            live_rejected.approval_nonce, "Rejected"
        );
        let expected_expired_rejected = format!(
            "{}  {:<KIND_COLUMN_WIDTH$}  rejected (payment)  (expired)",
            expired_rejected.approval_nonce, "Rejected"
        );

        assert_eq!(
            render_pending_row(&live_pending, NOW_MS),
            expected_live_pending
        );
        assert_eq!(
            render_pending_row(&expired_pending, NOW_MS),
            expected_expired_pending
        );
        assert_eq!(
            render_pending_row(&live_consumed, NOW_MS),
            expected_live_consumed
        );
        assert_eq!(
            render_pending_row(&expired_consumed, NOW_MS),
            expected_expired_consumed
        );
        assert_eq!(
            render_pending_row(&live_rejected, NOW_MS),
            expected_live_rejected
        );
        assert_eq!(
            render_pending_row(&expired_rejected, NOW_MS),
            expected_expired_rejected
        );

        let table = render_table(
            &ListData {
                revocations_checked: None,
                profile: Some("default".to_owned()),
                pending: vec![ListRow::new(&live_pending), ListRow::new(&expired_pending)],
                resolved: vec![
                    ListRow::new(&live_consumed),
                    ListRow::new(&expired_consumed),
                    ListRow::new(&live_rejected),
                    ListRow::new(&expired_rejected),
                ],
                expired_count: 3,
            },
            "default",
            NOW_MS,
            true,
        );
        assert_eq!(
            table,
            [
                expected_live_pending,
                expected_expired_pending,
                String::new(),
                "Resolved".to_owned(),
                expected_live_consumed,
                expected_expired_consumed,
                expected_live_rejected,
                expected_expired_rejected,
            ]
            .join("\n")
        );
    }

    #[test]
    fn render_table_hidden_expired_note_matches_omission_flag_and_count() {
        const NOW_MS: u64 = 1_700_000_000_000;

        for (include_expired, expired_count, expected) in [
            (false, 0, "No pending approvals for profile 'default'."),
            (
                false,
                1,
                "No pending approvals for profile 'default'.\n(1 expired entry not shown; run `stellar-agent approve gc --profile default` to clear)",
            ),
            (
                false,
                3,
                "No pending approvals for profile 'default'.\n(3 expired entries not shown; run `stellar-agent approve gc --profile default` to clear)",
            ),
            (true, 0, "No pending approvals for profile 'default'."),
            (true, 1, "No pending approvals for profile 'default'."),
            (true, 3, "No pending approvals for profile 'default'."),
        ] {
            let rendered = render_table(
                &ListData {
                    revocations_checked: None,
                    profile: Some("default".to_owned()),
                    pending: vec![],
                    resolved: vec![],
                    expired_count,
                },
                "default",
                NOW_MS,
                include_expired,
            );
            assert_eq!(
                rendered, expected,
                "include_expired={include_expired}, expired_count={expired_count}"
            );
        }
    }

    // ── render_pending_row / render_summary_line ─────────────────────────────

    #[test]
    fn render_pending_row_expiry_is_relative_to_now_not_creation() {
        // `PendingApproval::new_payment_pending` stamps `created_at_unix_ms`
        // from the real system clock, so the entry's real expiry is
        // `created_at + ttl`. A snapshot taken 9 of those 10 minutes later
        // must show ~1 remaining minute, not the full 10-minute TTL.
        let dir = TempDir::new().unwrap();
        let mut store = PendingApprovalStore::open(dir.path().join("default.toml")).unwrap();
        let long_ttl_ms = 10 * 60 * 1_000; // 10 minutes
        let entry = make_payment_entry(long_ttl_ms);
        let created_at_unix_ms = entry.created_at_unix_ms;
        store.insert(entry, created_at_unix_ms).unwrap();

        let nine_minutes_later = created_at_unix_ms + 9 * 60 * 1_000;
        let mut view = store
            .snapshot(nine_minutes_later)
            .into_iter()
            .next()
            .unwrap();
        let row = render_pending_row(&view, nine_minutes_later);
        assert!(
            row.contains("1m00s"),
            "row must show ~1 remaining minute, not the full 10-minute TTL: {row}"
        );
        view.attested = true;
        assert_eq!(
            render_pending_row(&view, nine_minutes_later),
            row.replace("(expires", "approved  (expires")
        );
    }

    #[test]
    fn render_pending_row_sanitizes_memo_escape_sequences() {
        let dir = TempDir::new().unwrap();
        let mut store = PendingApprovalStore::open(dir.path().join("default.toml")).unwrap();
        let envelope = fixtures::payment_envelope(
            SOURCE_G,
            DEST_G,
            "XLM",
            1_000,
            Some("hello\x1b[31mworld"),
            100,
            1,
        );
        let entry = PendingApproval::new_payment_pending(
            envelope.clone(),
            envelope.as_bytes(),
            DEST_G.to_owned(),
            1_000,
            "XLM".to_owned(),
            None,
            100,
            1,
            uid(),
            DEFAULT_TTL_MS,
        )
        .unwrap()
        .with_policy_request(
            &stellar_agent_core::policy::ApprovalRequest::new(String::new(), 60)
                .with_reason("review\x1b[2Kthis".to_owned()),
        );
        store.insert(entry, 0).unwrap();
        let view = store.snapshot(0).into_iter().next().unwrap();
        // The row renderer must not embed the raw ESC byte anywhere.
        let row = render_pending_row(&view, 0);
        assert!(!row.contains('\x1b'), "escape sequence must be escaped");
        assert!(row.contains("review\\u{1b}[2Kthis"), "{row}");
    }

    #[test]
    fn render_summary_line_covers_every_kind() {
        for (limit, shown) in [
            (None, "unlimited"),
            (Some(0), "0 stroops (removes the trustline)"),
            (Some(123456789), "12.3456789 USDC (123456789 stroops)"),
        ] {
            let dir = TempDir::new().unwrap();
            let mut store = PendingApprovalStore::open(dir.path().join("trustline.toml")).unwrap();
            store
                .insert(
                    fixtures::trustline_pending(
                        SOURCE_G,
                        "USDC",
                        USDC_ISSUER_G,
                        limit,
                        100,
                        42,
                        "1000".to_owned(),
                        DEFAULT_TTL_MS,
                    ),
                    0,
                )
                .unwrap();
            let view = store.snapshot(0).remove(0);
            assert_eq!(
                render_summary_line(&view),
                format!("trustline USDC:GBBD4...LFLA5 limit {shown} for {SOURCE_G}, memo none")
            );
            let json = serde_json::to_value(&view).unwrap();
            assert_eq!(
                json["summary"]["asset_issuer"],
                "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5"
            );
        }

        // Payment
        let dir = TempDir::new().unwrap();
        let mut store = PendingApprovalStore::open(dir.path().join("default.toml")).unwrap();
        store.insert(make_payment_entry(DEFAULT_TTL_MS), 0).unwrap();
        let mut view = store.snapshot(0).into_iter().next().unwrap();
        assert_eq!(
            render_summary_line(&view),
            format!(
                "pay 0.1 XLM (1000000 stroops) of XLM from {SOURCE_G} to {DEST_G}, memo text \"hi\""
            )
        );

        // Path payment
        let received = format!("USDC:{USDC_ISSUER_G}");
        if let ApprovalSummaryView::Payment {
            dest_asset,
            dest_amount_stroops,
            ..
        } = &mut view.summary
        {
            *dest_asset = Some(received.clone());
            *dest_amount_stroops = Some(2_500_000);
        }
        assert_eq!(
            render_summary_line(&view),
            format!(
                "pay up to 0.1 XLM (1000000 stroops) of XLM from {SOURCE_G} to {DEST_G}, who receives at least \
                 0.25 USDC (2500000 stroops) of {received}, memo text \"hi\""
            )
        );

        // Rejected tombstone
        let rejected_dir = TempDir::new().unwrap();
        let mut dir_store =
            PendingApprovalStore::open(rejected_dir.path().join("default.toml")).unwrap();
        let rejected_source = make_payment_entry(DEFAULT_TTL_MS);
        let nonce = rejected_source.approval_nonce.clone();
        dir_store.insert(rejected_source, 0).unwrap();
        dir_store.reject(&nonce, 0, DEFAULT_TTL_MS).unwrap();
        let rejected_view = dir_store.snapshot(0).into_iter().next().unwrap();
        assert!(render_summary_line(&rejected_view).contains("rejected"));
    }
    #[test]
    fn rule_approval_shape_reaches_cli_list() {
        use ed25519_dalek::{Signer, SigningKey};
        use stellar_agent_core::policy::{
            Decision,
            v1::{canonical::canonical_bytes, loader::load_signed_policy, signature::digest},
        };
        let dir = TempDir::new().unwrap();
        let key = SigningKey::from_bytes(&[61; 32]);
        let body = "version = 1\nscope = \"profile:shape\"\n[[rules]]\nmatch = { tool = \"*\", chain = \"*\" }\ncriteria = []\ndecision = \"require_approval\"\nttl_secs = 617\nreason = \"Treasury review\"\n";
        let sig = hex::encode(
            key.sign(&digest(&canonical_bytes(body).unwrap()))
                .to_bytes(),
        );
        let owner = stellar_strkey::ed25519::PublicKey(key.verifying_key().to_bytes()).to_string();
        let policy_path = dir.path().join("policy.toml");
        std::fs::write(
            &policy_path,
            format!("{body}\n[signature]\nowner_id = \"{owner}\"\nsig = \"{sig}\"\n"),
        )
        .unwrap();
        let policy = load_signed_policy(
            &policy_path,
            "shape",
            &key.verifying_key().to_bytes(),
            stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
        )
        .unwrap();
        let request = match &policy.rules[0].decision {
            Decision::RequireApproval(request) => Some(request),
            _ => None,
        }
        .expect("approval rule");
        let entry = make_payment_entry(DEFAULT_TTL_MS).with_policy_request(request);
        let now = entry.created_at_unix_ms;
        let store_path = dir.path().join("pending.toml");
        {
            let mut store = PendingApprovalStore::open(store_path.clone()).unwrap();
            store.insert(entry, now).unwrap();
        }
        let store = PendingApprovalStore::open(store_path).unwrap();
        let views = store.snapshot(now);
        let view = &views[0];
        let json = serde_json::to_value(view).unwrap();
        assert_eq!(json["reason"], "Treasury review");
        assert_eq!(view.expires_at_unix_ms - view.created_at_unix_ms, 617_000);
        let row = render_pending_row(view, now);
        assert!(row.contains("reason: Treasury review"), "{row}");
        assert!(row.contains("10m17s"), "{row}");
    }

    /// The tombstone view of `entry` after it is consumed with a 64-hex value
    /// and a confirmed outcome.
    fn consumed_view(entry: PendingApproval) -> (PendingApprovalView, String) {
        let dir = TempDir::new().unwrap();
        let mut store = PendingApprovalStore::open(dir.path().join("default.toml")).unwrap();
        let now_ms = entry.created_at_unix_ms;
        let nonce = entry.approval_nonce.clone();
        store.insert(entry, now_ms).unwrap();
        let value = "ab".repeat(32);
        assert!(
            store
                .consume(
                    &nonce,
                    &value,
                    stellar_agent_core::approval::ConsumedOutcome::Confirmed
                )
                .unwrap()
        );
        let view = store.snapshot(now_ms).pop().unwrap();
        let ApprovalSummaryView::Consumed {
            tx_hash_redacted, ..
        } = &view.summary
        else {
            panic!("{:?}", view.summary);
        };
        let redacted = tx_hash_redacted.clone();
        (view, redacted)
    }

    /// A consumed x402 payment approval names its value as the payment digest.
    #[test]
    fn a_consumed_x402_approval_names_the_payment_digest() {
        use stellar_xdr::{
            AccountId, ContractId, Hash, InvokeContractArgs, PublicKey, ScAddress, ScVal,
            SorobanAuthorizedFunction, SorobanAuthorizedInvocation, Uint256,
        };
        let root = SorobanAuthorizedInvocation {
            function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
                contract_address: ScAddress::Contract(ContractId(Hash([3; 32]))),
                function_name: "transfer".try_into().unwrap(),
                args: vec![
                    ScVal::Address(ScAddress::Account(AccountId(
                        PublicKey::PublicKeyTypeEd25519(Uint256([4; 32])),
                    ))),
                    ScVal::Address(ScAddress::Account(AccountId(
                        PublicKey::PublicKeyTypeEd25519(Uint256([5; 32])),
                    ))),
                    ScVal::from(123i128),
                ]
                .try_into()
                .unwrap(),
            }),
            sub_invocations: vec![].try_into().unwrap(),
        };
        let entry = PendingApproval::new_x402_pending(
            &[7; 32],
            &root,
            Some("pay.example.org".to_owned()),
            uid(),
            DEFAULT_TTL_MS,
        )
        .unwrap();
        let (view, redacted) = consumed_view(entry);
        assert_eq!(
            render_summary_line(&view),
            format!("spent (x402 payment), payment digest {redacted}, outcome confirmed")
        );
    }

    /// An open x402 row shows the amount and both addresses in full.
    #[test]
    fn an_open_x402_row_shows_its_terms() {
        let entry = fixtures::x402_pending_on_chain(
            stellar_agent_core::profile::caip2::Caip2::Testnet,
            fixtures::sc_contract(4),
            fixtures::sc_contract(5),
            ONE_MINUTE_MS,
        );
        let now_ms = entry.created_at_unix_ms;
        let view = PendingApprovalView::from_entry(&entry, now_ms);
        assert_eq!(
            render_pending_row(&view, now_ms),
            format!(
                "{}  {:<KIND_COLUMN_WIDTH$}  x402 payment of 10 base units of \
                 CABQGAYDAMBQGAYDAMBQGAYDAMBQGAYDAMBQGAYDAMBQGAYDAMBQGCK3 to \
                 CACQKBIFAUCQKBIFAUCQKBIFAUCQKBIFAUCQKBIFAUCQKBIFAUCQLC2U  (expires in 1m00s)",
                entry.approval_nonce, "X402Payment"
            )
        );
    }

    /// A consumed rule-proposal approval names its value as the proposal
    /// digest.
    #[test]
    fn consumed_rule_proposal_names_its_value_as_the_proposal_digest() {
        use stellar_agent_core::approval::{
            ContextRuleProposalSnapshot, RuleProposalContextType, RuleProposalSigner,
        };
        let entry = PendingApproval::new_rule_proposal_pending(
            "CDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD".to_owned(),
            "Test SDF Network ; September 2015".to_owned(),
            "stellar:testnet".to_owned(),
            ContextRuleProposalSnapshot::new(
                RuleProposalContextType::Default,
                "rule".to_owned(),
                None,
                vec![RuleProposalSigner::delegated(SOURCE_G.to_owned(), true)],
                vec![],
                vec![0],
                false,
                false,
            ),
            "rule".to_owned(),
            uid(),
            DEFAULT_TTL_MS,
        )
        .unwrap();
        let (view, redacted) = consumed_view(entry);
        assert_eq!(
            render_summary_line(&view),
            format!("spent (rule proposal), proposal digest {redacted}, outcome confirmed")
        );
    }

    /// A consumed MPP approval names its value as the charge digest.
    #[test]
    fn a_consumed_mpp_approval_names_the_charge_digest() {
        let (view, redacted) = consumed_view(stellar_agent_core::approval::fixtures::mpp_pending());
        assert_eq!(
            render_summary_line(&view),
            format!("spent (charge), charge digest {redacted}, outcome confirmed")
        );
    }

    /// A closed or inconsistent row names the kind in words, and an open row
    /// keeps the stored name in its column.
    #[test]
    fn closed_rows_name_the_kind_in_words() {
        let dir = TempDir::new().unwrap();
        let mut store = PendingApprovalStore::open(dir.path().join("default.toml")).unwrap();
        store.insert(make_payment_entry(DEFAULT_TTL_MS), 0).unwrap();
        let mut view = store.snapshot(0).remove(0);
        assert!(render_pending_row(&view, 0).contains("  PaymentSimulated  "));
        for (name, shown) in fixtures::SHOWN_KIND_NAMES {
            let shown = if shown.contains('\u{1b}') {
                r"<b>\u{202e}\u{1b}[2K"
            } else {
                shown
            };
            let original_kind_name = name.to_owned();
            view.summary = ApprovalSummaryView::Inconsistent {
                original_kind_name: original_kind_name.clone(),
                reason: String::new(),
            };
            let row = render_pending_row(&view, 0);
            let cells = format!(
                "  {shown:<KIND_COLUMN_WIDTH$}  inconsistent {shown}: cannot be approved  "
            );
            assert!(row.contains(&cells), "{row}");
            view.summary = ApprovalSummaryView::Rejected {
                original_kind_name: original_kind_name.clone(),
            };
            let row = render_pending_row(&view, 0);
            assert!(row.contains(&format!("  rejected ({shown})  ")), "{row}");
            view.summary = ApprovalSummaryView::Consumed {
                original_kind_name,
                tx_hash_redacted: "abab".to_owned(),
                outcome: "unknown".to_owned(),
            };
            let row = render_pending_row(&view, 0);
            assert!(row.contains(&format!("  spent ({shown})")), "{row}");
        }
    }

    /// Every other consumed approval keeps the transaction wording.
    #[test]
    fn a_consumed_payment_approval_keeps_the_transaction_wording() {
        let (view, redacted) = consumed_view(make_payment_entry(DEFAULT_TTL_MS));
        assert_eq!(
            render_summary_line(&view),
            format!("spent (payment) on {redacted}, outcome confirmed")
        );
    }
    #[test]
    fn approve_list_preserves_unicode_and_escapes_bidi_rule_names() {
        let dir = TempDir::new().unwrap();
        let mut store = PendingApprovalStore::open(dir.path().join("list.toml")).unwrap();
        use stellar_agent_core::approval::{
            ContextRuleProposalSnapshot, RuleProposalContextType, RuleProposalSigner,
        };
        let entry = PendingApproval::new_rule_proposal_pending(
            "CDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD".to_owned(),
            "Test SDF Network ; September 2015".to_owned(),
            "stellar:testnet".to_owned(),
            ContextRuleProposalSnapshot::new(
                RuleProposalContextType::Default,
                "rule".to_owned(),
                None,
                vec![RuleProposalSigner::delegated(SOURCE_G.to_owned(), true)],
                vec![],
                vec![0],
                false,
                false,
            ),
            "rule".to_owned(),
            uid(),
            DEFAULT_TTL_MS,
        )
        .unwrap();
        store.insert(entry, 0).unwrap();
        let mut view = store.snapshot(0).remove(0);
        for (name, shown) in [("café", "café"), ("rule\u{202e}", "rule\\u{202e}")] {
            if let ApprovalSummaryView::RuleProposal {
                summary_line,
                definition,
                ..
            } = &mut view.summary
            {
                *summary_line = name.to_owned();
                definition.name = name.to_owned();
            }
            view.reason = Some(name.to_owned());
            let row = render_pending_row(&view, 0);
            assert!(row.contains(&format!("{shown} on")), "{row}");
            assert!(!row.contains('\u{202e}'));
        }
    }

    #[test]
    fn the_gate_summary_shows_version_shasum_and_install_id() {
        let entry = PendingApproval::new_toolset_first_invoke_gate_pending(
            "my-toolset".to_owned(),
            "a".repeat(32),
            "1.2.3".to_owned(),
            "d".repeat(64),
            "sign-payment".to_owned(),
            "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF".to_owned(),
            "XLM".to_owned(),
            0,
            10,
            stellar_agent_core::approval::process_uid_for_attestation().unwrap(),
            ONE_MINUTE_MS,
        )
        .unwrap();
        let dir = tempfile::TempDir::new().unwrap();
        let mut store =
            stellar_agent_core::approval::PendingApprovalStore::open(dir.path().join("test.toml"))
                .unwrap();
        let now = entry.created_at_unix_ms;
        store.insert(entry, now).unwrap();
        let view = store.snapshot(now).remove(0);
        let line = render_summary_line(&view);
        assert!(line.contains(&format!(
            "toolset 'my-toolset' 1.2.3 ({}, install {}) requests sign-payment",
            "d".repeat(12),
            "a".repeat(32)
        )));
        assert!(!line.contains(&"d".repeat(13)));
    }

    /// SHA-256 of each pending row and summary line from fixed inputs.
    fn rendered_list_outputs() -> Vec<String> {
        use sha2::{Digest as _, Sha256};
        const NOW: u64 = 1_700_000_000_000;
        let dir = TempDir::new().unwrap();
        let mut store = PendingApprovalStore::open(dir.path().join("rows.toml")).unwrap();
        let entries = [
            fixtures::payment_pending(
                SOURCE_G,
                DEST_G,
                "XLM",
                1_000_000,
                Some("hi"),
                100,
                1,
                "1000".to_owned(),
                600_000,
            ),
            fixtures::trustline_pending(
                SOURCE_G,
                "USDC",
                USDC_ISSUER_G,
                Some(5),
                100,
                42,
                "1000".to_owned(),
                600_000,
            ),
        ];
        for (index, mut entry) in entries.into_iter().enumerate() {
            entry.approval_nonce = format!("{index}").repeat(22);
            entry.created_at_unix_ms = NOW;
            entry.expires_at_unix_ms = NOW + 600_000;
            store.insert(entry, NOW).unwrap();
        }
        store
            .snapshot(NOW)
            .iter()
            .flat_map(|view| {
                [
                    render_pending_row(view, NOW + 1_000),
                    render_summary_line(view),
                ]
            })
            .map(|text| stellar_agent_core::hex::encode(&Sha256::digest(text.as_bytes())))
            .collect()
    }

    /// The pinned digests of [`rendered_list_outputs`].
    const BASE_LIST_OUTPUTS: &[&str] = &[
        "da426cca8f46a9fe706175927c9631f7b1aa83af97f873d88c7cf3c296e1b139",
        "65c17542981894ace384326ece59cf118fd59b6af6cae634d9cd2b7eb3aa58c0",
        "143a626ceff7975f1a460ef4a7b0f073e02f385235b039afc80fc9f18f59e004",
        "72c3fd5db150991a6340f8ea833424d63e7777a30d9f821c69310606667d9fed",
    ];

    #[test]
    fn list_renderers_keep_base_bytes() {
        assert_eq!(rendered_list_outputs(), BASE_LIST_OUTPUTS);
    }

    /// The owner sees the base. For a payment and a toolset grant to
    /// M0 or M17, the approval UI, `approve list` and `approve run` show the
    /// full M and a base account row; G payments and grants render without
    /// one.
    #[test]
    #[serial_test::serial]
    fn muxed_approval_shows_base_account() {
        let guard_home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            guard_home
                .path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _guard_home = stellar_agent_test_support::StellarAgentHomeGuard::new(guard_home.path());
        use stellar_agent_core::approval::view::ApprovalSummaryView;
        let key = [0xAE; 32];
        let g = format!("{}", stellar_strkey::ed25519::PublicKey(key));
        let m = |id: u64| {
            format!(
                "{}",
                stellar_strkey::ed25519::MuxedAccount { ed25519: key, id }
            )
        };
        let payment = |destination: &str| {
            let mut builder = stellar_agent_network::builder::ClassicOpBuilder::new(
                SOURCE_G,
                41,
                stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
                100,
            );
            builder
                .payment(
                    destination,
                    stellar_agent_core::StellarAmount::from_stroops(2_500_000),
                    &stellar_agent_network::builder::Asset::Native,
                )
                .map(|_| ())
                .unwrap();
            let envelope = builder.build().unwrap();
            PendingApproval::new_payment_pending(
                envelope.clone(),
                envelope.as_bytes(),
                destination.to_owned(),
                2_500_000,
                "XLM".to_owned(),
                None,
                100,
                42,
                uid(),
                DEFAULT_TTL_MS,
            )
            .unwrap()
        };
        let gate = |destination: &str| {
            PendingApproval::new_toolset_first_invoke_gate_pending(
                "mux-tools".to_owned(),
                "a".repeat(32),
                "1.0.0".to_owned(),
                "d".repeat(64),
                "sign-payment".to_owned(),
                destination.to_owned(),
                "XLM".to_owned(),
                0,
                10,
                uid(),
                DEFAULT_TTL_MS,
            )
            .unwrap()
        };
        let context = {
            let profile = stellar_agent_core::profile::schema::Profile::builder_testnet(
                "svc", "default", "nonce", "default",
            )
            .build();
            stellar_agent_core::approval::ApprovalContext::from_profile("render-test", &profile)
        };
        let base_row = format!("Base account</div>\n      <div class=\"addr\">{g}</div>");
        for (destination, muxed) in [(g.clone(), false), (m(0), true), (m(17), true)] {
            for entry in [payment(&destination), gate(&destination)] {
                let dir = TempDir::new().unwrap();
                {
                    let mut store =
                        PendingApprovalStore::open(dir.path().join("mux.toml")).unwrap();
                    store.insert(entry.clone(), 0).unwrap();
                }
                // The entry survives a reload of the store file.
                let store = PendingApprovalStore::open(dir.path().join("mux.toml")).unwrap();
                let view = store.snapshot(0).remove(0);
                let base = match &view.summary {
                    ApprovalSummaryView::Payment { to, to_base, .. } => {
                        assert_eq!(to, &destination);
                        to_base.clone()
                    }
                    ApprovalSummaryView::ToolsetFirstInvokeGate {
                        destination: shown,
                        destination_base,
                        ..
                    } => {
                        assert_eq!(shown, &destination);
                        destination_base.clone()
                    }
                    other => panic!("{other:?}"),
                };
                assert_eq!(base, muxed.then(|| g.clone()), "{destination}");

                let html = stellar_agent_approval_ui::render_summary_html(&view);
                let line = render_summary_line(&view);
                let mut sink = Vec::new();
                crate::commands::approve::run::write_summary(&entry, &context, &mut sink).unwrap();
                let run = String::from_utf8(sink).unwrap();
                if muxed {
                    assert!(html.contains(&destination), "{html}");
                    assert!(html.contains(&base_row), "{html}");
                    assert!(line.contains(&destination), "{line}");
                    assert!(line.contains(&format!("(base account {g})")), "{line}");
                    assert!(run.contains(&destination), "{run}");
                    assert!(
                        run.contains(&format!("  Base account:      {g}\n")),
                        "{run}"
                    );
                } else {
                    assert!(!html.contains("Base account"), "{html}");
                    assert!(!line.contains("base account"), "{line}");
                    assert!(!run.contains("Base account"), "{run}");
                }
            }
        }
    }

    use stellar_agent_core::approval::store::ApprovalKind;

    /// The G account the consent cases name and its maximum-ID M address.
    const CONSENT_G: &str = "GDK5LVOV2XK5LVOV2XK5LVOV2XK5LVOV2XK5LVOV2XK5LVOV2XK5LCRG";
    const CONSENT_MMAX: &str =
        "MDK5LVOV2XK5LVOV2XK5LVOV2XK5LVOV2XK5LVOV2XK5LVOV2XK5L7777777777774ZMO";

    fn consent_context() -> stellar_agent_core::approval::ApprovalContext {
        let profile = stellar_agent_core::profile::schema::Profile::builder_testnet(
            "svc", "default", "nonce", "default",
        )
        .build();
        stellar_agent_core::approval::ApprovalContext::from_profile("render-test", &profile)
    }

    fn gate_entry(toolset: &str, destination: &str) -> PendingApproval {
        PendingApproval::new_toolset_first_invoke_gate_pending(
            toolset.to_owned(),
            "a".repeat(32),
            "1.0.0".to_owned(),
            "d".repeat(64),
            "sign-payment".to_owned(),
            destination.to_owned(),
            "XLM".to_owned(),
            0,
            10,
            process_uid_for_attestation().unwrap(),
            DEFAULT_TTL_MS,
        )
        .unwrap()
    }

    /// The stored view of `entry`, the page, the `approve list` line, and
    /// the `approve` prompt.
    fn rendered(entry: &PendingApproval) -> (PendingApprovalView, String, String, String) {
        let dir = TempDir::new().unwrap();
        let mut store = PendingApprovalStore::open(dir.path().join("consent.toml")).unwrap();
        store.insert(entry.clone(), 0).unwrap();
        let view = store.snapshot(0).remove(0);
        let html = stellar_agent_approval_ui::render_summary_html(&view);
        let line = render_pending_row(&view, 0);
        let mut sink = Vec::new();
        crate::commands::approve::run::write_summary(entry, &consent_context(), &mut sink).unwrap();
        (view, html, line, String::from_utf8(sink).unwrap())
    }

    /// The `approve list` row of a clawback opt-in shows the whole issuer.
    #[test]
    #[serial_test::serial]
    fn clawback_opt_in_row_shows_the_whole_issuer() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let entry = stellar_agent_core::approval::fixtures::clawback_opt_in_pending(
            "stellar:testnet",
            CONSENT_G,
        );
        let (_, _, line, _) = rendered(&entry);
        assert!(
            line.contains(&format!("clawback opt-in for USDC:{CONSENT_G}")),
            "{line}"
        );
    }

    /// A toolset grant to G or to the maximum-ID M shows the complete
    /// address on the page, the list line, and the prompt; M shows its base
    /// row and G shows none.
    #[test]
    #[serial_test::serial]
    fn toolset_consent_shows_the_complete_destination() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (_, html, line, run) = rendered(&gate_entry("pay-tools", CONSENT_G));
        assert!(
            html.contains(&format!(
                "Destination</div>\n      <div class=\"addr\">{CONSENT_G}</div>"
            )),
            "{html}"
        );
        assert!(!html.contains("GDK5L...5LCRG"), "{html}");
        assert!(!html.contains("Base account"), "{html}");
        assert!(
            line.contains(&format!("requests sign-payment to {CONSENT_G}")),
            "{line}"
        );
        assert!(!line.contains("base account"), "{line}");
        assert!(
            run.contains(&format!("  Destination:       {CONSENT_G}\n")),
            "{run}"
        );
        assert!(
            run.contains(&format!("  Package SHA-256:   {}\n", "d".repeat(12))),
            "{run}"
        );
        assert!(!run.contains("Base account"), "{run}");

        let (_, html, line, run) = rendered(&gate_entry("pay-tools", CONSENT_MMAX));
        assert!(
            html.contains(&format!(
                "Destination</div>\n      <div class=\"addr\">{CONSENT_MMAX}</div>"
            )),
            "{html}"
        );
        assert!(
            html.contains(&format!(
                "Base account</div>\n      <div class=\"addr\">{CONSENT_G}</div>"
            )),
            "{html}"
        );
        assert!(
            line.contains(&format!("to {CONSENT_MMAX} (base account {CONSENT_G})")),
            "{line}"
        );
        assert!(
            run.contains(&format!("  Destination:       {CONSENT_MMAX}\n")),
            "{run}"
        );
        assert!(
            run.contains(&format!("  Base account:      {CONSENT_G}\n")),
            "{run}"
        );
    }

    /// Contract payments retain their full destination in the list and JSON.
    #[test]
    #[serial_test::serial]
    fn contract_list_shows_the_complete_destination() {
        let entry = fixtures::sac_payment_pending(
            stellar_agent_core::profile::caip2::Caip2::Testnet,
            stellar_agent_core::approval::IntentAsset::Native,
        );
        let dir = tempfile::TempDir::new().unwrap();
        let mut store = stellar_agent_core::approval::PendingApprovalStore::open(
            dir.path().join("contract.toml"),
        )
        .unwrap();
        store
            .insert(entry.clone(), entry.created_at_unix_ms)
            .unwrap();
        let view = store.snapshot(entry.created_at_unix_ms).remove(0);
        let line = render_pending_row(&view, entry.created_at_unix_ms);
        assert!(
            line.contains("CABAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAFNSZ"),
            "full contract destination"
        );
        let json = serde_json::to_value(&view).unwrap();
        assert_eq!(json["summary"]["fee_stroops"], "500100");
    }

    /// A payment to the maximum-ID M shows its complete `to` and its base
    /// row on the page, the list line, and the prompt.
    #[test]
    #[serial_test::serial]
    fn payment_consent_shows_the_complete_destination() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let entry = fixtures::payment_pending(
            SOURCE_G,
            CONSENT_MMAX,
            "XLM",
            2_500_000,
            None,
            100,
            42,
            process_uid_for_attestation().unwrap(),
            DEFAULT_TTL_MS,
        );
        let (view, html, line, run) = rendered(&entry);
        let ApprovalSummaryView::Payment { to, to_base, .. } = &view.summary else {
            panic!("{:?}", view.summary)
        };
        assert_eq!(to, CONSENT_MMAX);
        assert_eq!(to_base.as_deref(), Some(CONSENT_G));
        assert!(html.contains(CONSENT_MMAX), "{html}");
        assert!(
            html.contains(&format!(
                "Base account</div>\n      <div class=\"addr\">{CONSENT_G}</div>"
            )),
            "{html}"
        );
        assert!(line.contains(CONSENT_MMAX), "{line}");
        assert!(
            line.contains(&format!("(base account {CONSENT_G})")),
            "{line}"
        );
        assert!(run.contains(CONSENT_MMAX), "{run}");
        assert!(
            run.contains(&format!("  Base account:      {CONSENT_G}\n")),
            "{run}"
        );
    }

    /// A toolset request whose stored `destination` has a bad checksum, with
    /// control and multibyte text, renders as inconsistent and escaped, stays
    /// listable and rejectable, and refuses approval with
    /// `approval.entry_inconsistent`. A payment whose stored `summary_to`
    /// has a bad checksum shows the envelope's destination, never the stored
    /// text, and refuses approval with the same code.
    #[test]
    #[serial_test::serial]
    fn malformed_consent_terms_render_escaped() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        // Stores `entry`, replaces its one `from` with `to` in the stored
        // file, and reopens the store.
        fn stored_with(
            dir: &TempDir,
            entry: &PendingApproval,
            from: &str,
            to: &str,
        ) -> PendingApprovalStore {
            let path = dir.path().join("malformed.toml");
            PendingApprovalStore::open(path.clone())
                .unwrap()
                .insert(entry.clone(), 0)
                .unwrap();
            let text = std::fs::read_to_string(&path).unwrap();
            assert_eq!(text.matches(from).count(), 1, "{text}");
            std::fs::write(&path, text.replace(from, to)).unwrap();
            PendingApprovalStore::open(path).unwrap()
        }

        // The toolset `destination` with a bad checksum.
        let bad_g = format!("{}A", &CONSENT_G[..CONSENT_G.len() - 1]);
        let gate = gate_entry("tools", CONSENT_G);
        let dir = TempDir::new().unwrap();
        let mut store = stored_with(&dir, &gate, CONSENT_G, &bad_g);
        let loaded = store.get(&gate.approval_nonce).unwrap().clone();
        let view = store.snapshot(0).remove(0);
        assert!(
            matches!(view.summary, ApprovalSummaryView::Inconsistent { .. }),
            "{:?}",
            view.summary
        );
        let html = stellar_agent_approval_ui::render_summary_html(&view);
        assert!(!html.contains(&bad_g), "{html}");
        let mut sink = Vec::new();
        crate::commands::approve::run::write_summary(&loaded, &consent_context(), &mut sink)
            .unwrap();
        let run = String::from_utf8(sink).unwrap();
        assert!(run.contains("INCONSISTENT"), "{run}");
        assert_eq!(
            stellar_agent_core::approval::verify_entry_terms(&loaded.kind)
                .unwrap_err()
                .code(),
            "approval.entry_inconsistent"
        );
        assert!(
            store
                .reject(&gate.approval_nonce, 0, DEFAULT_TTL_MS)
                .unwrap()
        );
        assert!(matches!(
            store.snapshot(0).remove(0).summary,
            ApprovalSummaryView::Rejected { .. }
        ));

        // The payment `summary_to` with a bad checksum.
        let bad_m = format!("{}A", &CONSENT_MMAX[..CONSENT_MMAX.len() - 1]);
        let payment = fixtures::payment_pending(
            SOURCE_G,
            CONSENT_MMAX,
            "XLM",
            2_500_000,
            None,
            100,
            42,
            process_uid_for_attestation().unwrap(),
            DEFAULT_TTL_MS,
        );
        let dir = TempDir::new().unwrap();
        let mut store = stored_with(&dir, &payment, CONSENT_MMAX, &bad_m);
        let loaded = store.get(&payment.approval_nonce).unwrap().clone();
        let view = store.snapshot(0).remove(0);
        let ApprovalSummaryView::Payment { to, .. } = &view.summary else {
            panic!("{:?}", view.summary)
        };
        assert_eq!(to, CONSENT_MMAX, "the view decodes the envelope");
        let html = stellar_agent_approval_ui::render_summary_html(&view);
        assert!(html.contains(CONSENT_MMAX), "{html}");
        assert!(!html.contains(&bad_m), "{html}");
        assert!(render_pending_row(&view, 0).contains(CONSENT_MMAX));
        assert_eq!(
            stellar_agent_core::approval::verify_stored_destination(&loaded.kind)
                .unwrap_err()
                .code(),
            "approval.entry_inconsistent"
        );
        assert!(
            store
                .reject(&payment.approval_nonce, 0, DEFAULT_TTL_MS)
                .unwrap()
        );

        // Control and multibyte text renders escaped on the page, the list
        // line, and the prompt.
        let hostile = "t<b>\u{e9}\u{1b}[31m\u{202e}";
        let mut entry = gate_entry("tools", CONSENT_MMAX);
        let (mut view, _, _, _) = rendered(&entry);
        if let ApprovalSummaryView::ToolsetFirstInvokeGate { toolset_name, .. } = &mut view.summary
        {
            hostile.clone_into(toolset_name);
        }
        let html = stellar_agent_approval_ui::render_summary_html(&view);
        assert!(html.contains("t&lt;b&gt;\u{e9}"), "{html}");
        assert!(!html.contains("<b>"), "{html}");
        assert!(html.contains(CONSENT_MMAX), "{html}");
        let line = render_pending_row(&view, 0);
        assert!(
            !line.contains('\u{1b}') && !line.contains('\u{202e}'),
            "{line:?}"
        );
        assert!(line.contains(CONSENT_MMAX), "{line}");
        if let ApprovalKind::ToolsetFirstInvokeGate { toolset_name, .. } = &mut entry.kind {
            hostile.clone_into(toolset_name);
        }
        let mut sink = Vec::new();
        crate::commands::approve::run::write_summary(&entry, &consent_context(), &mut sink)
            .unwrap();
        let run = String::from_utf8(sink).unwrap();
        assert!(
            !run.contains('\u{1b}') && !run.contains('\u{202e}'),
            "{run:?}"
        );
        assert!(run.contains(CONSENT_MMAX), "{run}");
    }
}
