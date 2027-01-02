//! Server-rendered HTML of the inbox, detail, consent and session bootstrap
//! pages.
//!
//! # No script from page content
//!
//! A page holds no inline script, so the CSP stays at `script-src 'self'`. Values
//! for the page scripts travel in a `<script type="application/json">` data
//! island, which the browser does not execute; [`json_data_island`] escapes it. A
//! value in the HTML body passes through [`escape_value`], or through
//! [`html_escape`] when it holds no untrusted text.
//!
//! # What the operator consents to
//!
//! The terms of a request are rendered by the server, so they are on the detail
//! and consent pages even when no script runs. Of these terms a script only
//! formats the timestamps and the remaining time; the raw timestamps stay
//! without it.
//!
//! Payment, claim and trustline terms come from the entry's envelope through
//! [`PendingApprovalView`], or from the authenticated intent when the entry signs
//! one. The configured [`PageIdentity`] changes the name and mark of a page,
//! never the terms.

use std::borrow::Cow;

use stellar_agent_core::amount::StellarAmount;
use stellar_agent_core::approval::view::format_trustline_limit;
use stellar_agent_core::approval::witness::APPROVAL_EXECUTION_MAX_MS;
use stellar_agent_core::approval::{
    APPROVED_MESSAGE, ApprovalKind, ApprovalSummaryView, ContextRuleProposalSnapshot,
    IntentPayloadView, IntentView, PendingApprovalView, RuleProposalContextType,
    RuleProposalSignerKind, try_decode_spending_limit_params,
};
use stellar_agent_core::asset_id::asset_code;
use stellar_agent_core::observability::redact::escape_untrusted_text;
use stellar_agent_core::profile::name::shell_word;
use stellar_agent_loopback_http::brand::{BRAND_STYLE, PageIdentity};

// Shared with `stellar-agent-approval-remote`, so both surfaces use one escaping
// function.
pub use stellar_agent_loopback_http::escape::html_escape;
use stellar_agent_loopback_http::escape::json_data_island;

/// The rules of the inbox rows, the heading of the settled section and the
/// empty state.
///
/// `stellar-agent-approval-remote` uses the same rules, because it shows the same
/// row markup.
pub const INBOX_STYLE: &str = r"
.approval {
  display: flex;
  align-items: center;
  gap: 14px;
  background: #ffffff;
  border: 2px solid var(--field-border);
  border-radius: 12px;
  padding: 14px 18px;
  margin-bottom: 12px;
  text-decoration: none;
  color: inherit;
}
.ap-main { flex: 1; min-width: 0; }
.ap-title { font-size: 15px; font-weight: 700; color: var(--ink-navy); }
.ap-meta {
  font-size: 12px;
  color: var(--muted-blue);
  margin-top: 2px;
  font-family: var(--font-mono);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.ap-exp { font-size: 11.5px; color: var(--body-blue); white-space: nowrap; text-align: right; }
.ap-exp b { font-weight: 700; }
.ap-exp b.soon { color: var(--danger-ink); }
.chev { color: var(--detail-blue-1); font-size: 18px; }
#settled h2 { font-size: 15px; font-weight: 700; color: var(--ink-navy); margin: 28px 0 12px; }
.empty { text-align: center; padding: 28px 0 6px; }
.empty .buddy { width: 64px; margin: 0 auto; }
.empty p { font-size: 13px; color: var(--muted-blue); margin-top: 8px; }
.ap-meta.agent-reference,
.ap-meta.muxed,
.ap-meta.clawback-opt-in,
.ap-meta.x402-payment,
.ap-meta.toolset-gate { overflow: visible; text-overflow: clip; white-space: normal; overflow-wrap: anywhere; }
";

/// The rules of the decision card and its result panel, also used by
/// `stellar-agent-approval-remote`.
pub const DETAIL_STYLE: &str = r"
.approval-context {
  background: var(--field);
  border-bottom: 1px solid var(--field-border);
  padding: 12px 16px;
}
.decision {
  background: #ffffff;
  border: 2px solid var(--field-border);
  border-radius: 14px;
  padding: 22px 24px;
}
.d-kind { display: flex; align-items: center; gap: 10px; margin-bottom: 14px; flex-wrap: wrap; }
.d-origin { font-size: 12px; color: var(--muted-blue); }
.d-amount {
  font-size: 32px;
  font-weight: 800;
  color: var(--ink-navy);
  letter-spacing: -.5px;
  word-break: break-word;
}
.d-amount small {
  font-size: 13px;
  font-weight: 600;
  color: var(--muted-blue);
  margin-left: 8px;
  white-space: nowrap;
}
.expiry { margin-top: 14px; font-size: 12.5px; color: var(--body-blue); line-height: 1.5; }
.expiry b { color: var(--ink-navy); }
.attested { margin-top: 18px; }
.attested h2 {
  font-size: 11px;
  font-weight: 700;
  letter-spacing: .8px;
  text-transform: uppercase;
  color: var(--muted-blue);
  margin-bottom: 6px;
}
.attested p { font-size: 12.5px; color: var(--body-blue); margin-bottom: 8px; line-height: 1.5; }
.result { margin-top: 16px; font-size: 13px; color: var(--body-blue); }
.result p { margin-bottom: 8px; }
.copy-btn {
  margin-top: 8px;
  border-radius: 8px;
  padding: 8px 14px;
  font-size: 13px;
  font-weight: 600;
  border: 2px solid var(--field-border);
  background: #ffffff;
  color: var(--face-navy);
  cursor: pointer;
  font-family: inherit;
}
";

// The inbox script uses this name. The CLI exposes the reference as business_id.
const AGENT_REFERENCE_KEY: &str = "agent_reference";
/// Labels the agent reference in the inbox, on the passkey page, and in `approve list`.
pub const AGENT_REFERENCE_LABEL: &str = "Reference from the agent";

/// The entries as JSON for the inbox script, with agent references when available.
///
/// The summary of a trustline gets `limit_text`, and that of a closed or
/// inconsistent entry gets `original_kind_text`. The fields are only for display,
/// so they are added here and not in [`PendingApprovalView`], which the CLI prints
/// as JSON.
///
/// Control and direction-override characters in every string become visible
/// escapes. The strings are not HTML-escaped, so a script must insert them as
/// text.
#[must_use]
pub fn pending_json_value(pending: &[PendingApprovalView]) -> serde_json::Value {
    fn escape(value: &mut serde_json::Value) {
        match value {
            serde_json::Value::String(text) => {
                *text = stellar_agent_core::observability::escape_untrusted_text(text)
            }
            serde_json::Value::Array(values) => values.iter_mut().for_each(escape),
            serde_json::Value::Object(fields) => fields.values_mut().for_each(escape),
            _ => {}
        }
    }
    let mut entries: Vec<serde_json::Value> = pending
        .iter()
        .map(|view| {
            let mut entry = serde_json::json!(view);
            if let Some(reference) = &view.agent_reference {
                entry[AGENT_REFERENCE_KEY] = reference.as_str().into();
            }
            match &view.summary {
                ApprovalSummaryView::Trustline {
                    asset_code,
                    limit_stroops,
                    ..
                } => {
                    entry["summary"]["limit_text"] =
                        format_trustline_limit(*limit_stroops, asset_code).into();
                }
                ApprovalSummaryView::Inconsistent {
                    original_kind_name, ..
                }
                | ApprovalSummaryView::Rejected { original_kind_name }
                | ApprovalSummaryView::Consumed {
                    original_kind_name, ..
                } => {
                    entry["summary"]["original_kind_text"] =
                        ApprovalKind::shown_name(original_kind_name).into();
                }
                _ => {}
            }
            entry
        })
        .collect();
    entries.iter_mut().for_each(escape);
    entries.into()
}

/// Renders the page that hands the session proof to the browser.
///
/// The proof travels in the data island. `/static/session-bootstrap.js` stores it
/// in `sessionStorage` and opens the landing page.
///
/// Returns `None` for a purpose without a fixed landing page. Its listener calls
/// [`render_session_bootstrap_destination`].
#[must_use]
pub(crate) fn render_session_bootstrap_page(
    proof_hex: &str,
    purpose: crate::auth::SessionPurpose,
) -> Option<String> {
    purpose
        .landing_path()
        .map(|path| render_session_bootstrap_destination(proof_hex, purpose, path))
}

/// [`render_session_bootstrap_page`] with the landing page `destination`.
///
/// The listener selects `destination`; it never comes from the request, which
/// could otherwise redirect the operator.
#[must_use]
pub(crate) fn render_session_bootstrap_destination(
    proof_hex: &str,
    purpose: crate::auth::SessionPurpose,
    destination: &str,
) -> String {
    let data_island = json_data_island(&serde_json::json!({
        "proof": proof_hex,
        "storageKey": purpose.proof_storage_key(),
        "next": destination,
    }));
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="referrer" content="no-referrer">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Opening the wallet page</title>
</head>
<body>
  <p id="bootstrap-status">Opening the wallet page&hellip;</p>
  <noscript><p>This page needs JavaScript to finish opening. Enable it and restart the command for a new link.</p></noscript>
  <script type="application/json" id="session-bootstrap-data">{data_island}</script>
  <script src="/static/session-bootstrap.js"></script>
</body>
</html>"#
    )
}

/// Whether an approval page can approve this kind of entry.
///
/// A passkey request is approved in the WebAuthn bridge. A rejected, spent or
/// inconsistent entry cannot be approved.
#[must_use]
pub fn kind_is_approvable(summary: &ApprovalSummaryView) -> bool {
    matches!(
        summary,
        ApprovalSummaryView::Payment { .. }
            | ApprovalSummaryView::X402Payment { .. }
            | ApprovalSummaryView::Claim { .. }
            | ApprovalSummaryView::Trustline { .. }
            | ApprovalSummaryView::ToolsetFirstInvokeGate { .. }
            | ApprovalSummaryView::TrustlineClawbackOptIn { .. }
            | ApprovalSummaryView::RuleProposal { .. }
            | ApprovalSummaryView::MppCharge { .. }
    )
}

/// [`render_inbox_shell`] for the loopback inbox, with the fields that only its
/// script reads.
#[must_use]
pub(crate) fn render_inbox_page(
    pending: &[PendingApprovalView],
    settled: &[PendingApprovalView],
    unavailable: bool,
    expired_count: usize,
    include_expired: bool,
    activity_csrf_hex: &str,
    identity: &PageIdentity,
) -> String {
    let surface_fields = serde_json::Map::from_iter([
        ("expired_count".to_owned(), expired_count.into()),
        ("include_expired".to_owned(), include_expired.into()),
        ("activity_csrf".to_owned(), activity_csrf_hex.into()),
    ]);
    render_inbox_shell(pending, settled, unavailable, surface_fields, identity)
}

/// What `#status` says while the approval store cannot be read. The script
/// shows it from `data-unavailable` after a failed poll.
const LIST_UNAVAILABLE_NOTICE: &str = "The list cannot be read right now. This page tries again.";

/// Renders the inbox page of both approval surfaces.
///
/// `pending` holds the entries that await a decision and `settled` the others.
/// `surface_fields` are the values that only the script of one surface reads.
/// With `unavailable` the page says that the list cannot be read, so it does
/// not claim that nothing waits.
///
/// The empty state is always in the markup, because the script cannot create
/// the brand mark itself and only toggles the attribute.
#[must_use]
pub fn render_inbox_shell(
    pending: &[PendingApprovalView],
    settled: &[PendingApprovalView],
    unavailable: bool,
    surface_fields: serde_json::Map<String, serde_json::Value>,
    identity: &PageIdentity,
) -> String {
    let mut data = surface_fields;
    data.insert("pending".to_owned(), pending_json_value(pending));
    data.insert("settled".to_owned(), pending_json_value(settled));
    data.insert("unavailable".to_owned(), unavailable.into());
    let data_island = json_data_island(&data.into());
    let title = identity.page_title("Approvals");
    let topbar = identity.topbar_html("Approvals");
    let empty_mark = identity.empty_state_mark_html();
    let empty_hidden = if pending.is_empty() && !unavailable {
        ""
    } else {
        " hidden"
    };
    let status = if unavailable {
        LIST_UNAVAILABLE_NOTICE
    } else {
        "Loading&hellip;"
    };

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{title}</title>
  <style>{BRAND_STYLE}{INBOX_STYLE}</style>
</head>
<body>
{topbar}
  <main class="content">
    <h1>Pending approvals</h1>
    <p class="sub" id="status" data-unavailable="{LIST_UNAVAILABLE_NOTICE}">{status}</p>
    <div id="inbox"></div>
    <div class="empty" id="empty-state"{empty_hidden}>
      {empty_mark}
      <p>All caught up &mdash; no approvals waiting.</p>
    </div>
    <div id="settled"></div>
  </main>
  <script type="application/json" id="pending-data">{data_island}</script>
  <script src="/static/app-shared.js"></script>
  <script src="/static/app.js"></script>
</body>
</html>"#
    )
}

/// Renders the page for a nonce that has no entry; the caller sets the HTTP
/// status.
///
/// `trust_line` is inserted unescaped, so the caller passes only trusted markup
/// such as `TRUST_LINE_LOOPBACK` or `TRUST_LINE_SELF_HOSTED` of
/// `stellar_agent_loopback_http::brand`. The page does not repeat the requested
/// nonce.
#[must_use]
pub fn render_not_found_page(identity: &PageIdentity, trust_line: &str) -> String {
    render_undecidable_page(
        "Approval not found",
        "Approval ID must identify a pending approval; return to the inbox and
         select an available request.",
        BACK_TO_INBOX_LINE,
        identity,
        trust_line,
    )
}

/// Renders the page of a request whose durable record is revoked.
///
/// A block ends the request, so the page has no button, no script and no data of
/// the request. `trust_line` is as for [`render_not_found_page`].
#[must_use]
pub(crate) fn render_blocked_page(identity: &PageIdentity, trust_line: &str) -> String {
    render_undecidable_page(
        "Request blocked",
        BLOCKED_MESSAGE,
        BACK_TO_INBOX_LINE,
        identity,
        trust_line,
    )
}

/// Renders the page that a busy wallet answers instead of the requested one.
///
/// It names no way back, because the ceremony of one command has no inbox.
/// `trust_line` is as for [`render_not_found_page`].
#[must_use]
pub(crate) fn render_busy_page(identity: &PageIdentity, trust_line: &str) -> String {
    render_undecidable_page(
        "The wallet is busy",
        "The wallet is busy with another request. This page tries again.",
        "",
        identity,
        trust_line,
    )
}

/// The way back of [`render_undecidable_page`] on a surface with an inbox.
const BACK_TO_INBOX_LINE: &str =
    r#"      <p class="help"><a class="back" href="/inbox">&larr; Back to inbox</a></p>"#;

/// A page that takes no decision: one sentence and `way_back`, which is empty
/// or [`BACK_TO_INBOX_LINE`]. `heading`, `lead` and `way_back` are fixed texts,
/// inserted unescaped.
pub(crate) fn render_undecidable_page(
    heading: &'static str,
    lead: &'static str,
    way_back: &'static str,
    identity: &PageIdentity,
    trust_line: &str,
) -> String {
    let title = identity.page_title(heading);
    let card_header = identity.card_header_html();
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{title}</title>
  <style>{BRAND_STYLE}</style>
</head>
<body>
  <main class="page">
    <div class="card">
{card_header}
      <h1>{heading}</h1>
      <p class="lead">{lead}</p>
{way_back}
{trust_line}
    </div>
  </main>
</body>
</html>"#
    )
}

/// Renders the detail page of an entry on the loopback inbox.
///
/// `view_digest_hex` is the [`approval_view_digest`] of the entry behind `view`,
/// read from the same store handle. The page carries it only when it offers an
/// approve. The approve returns it, so it attests only the entry that this page
/// shows.
///
/// [`approval_view_digest`]: stellar_agent_core::approval::approval_view_digest
#[must_use]
pub(crate) fn render_detail_page(
    view: &PendingApprovalView,
    context: &stellar_agent_core::approval::ApprovalContext,
    csrf_hex: &str,
    activity_csrf_hex: &str,
    consent: &ConsentState,
    view_digest_hex: Option<&str>,
    identity: &PageIdentity,
) -> String {
    render_detail_page_with(
        view,
        context,
        csrf_hex,
        consent,
        view_digest_hex,
        identity,
        DetailSurface::Loopback {
            activity_csrf_hex,
            decisions: true,
        },
    )
}

/// What a page or a decision answer says about the recorded consent of an entry.
///
/// The caller checks the consent before it chooses a settled state; the page only
/// shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConsentState {
    /// The entry is undecided or lapsed, or a check of its recorded consent
    /// failed.
    NotSettled,
    /// The approval stands, and the wallet reads it from its own record.
    Settled,
    /// The approval stands, and the owner gives this attestation of a rule
    /// proposal to the agent.
    SettledWithAttestation(String),
}

impl ConsentState {
    /// The state of a consent that passed every check of the caller.
    ///
    /// `attestation` is the entry's
    /// [`attestation_for_agent`](stellar_agent_core::approval::PendingApproval::attestation_for_agent).
    #[must_use]
    pub fn settled(attestation: Option<String>) -> Self {
        attestation.map_or(Self::Settled, Self::SettledWithAttestation)
    }
}

/// The listener that serves a detail page.
#[derive(Clone, Copy, Debug)]
pub enum DetailSurface<'a> {
    /// A page of this crate's consent and inbox listeners.
    Loopback {
        /// The CSRF value of `POST /session/activity`.
        activity_csrf_hex: &'a str,
        /// Whether this page can post a decision.
        decisions: bool,
    },
    /// The standard remote-approval listener, whose page can post a decision.
    Remote,
    /// A signed-origin listener. Its page takes no decision, because a decision
    /// there needs a passkey assertion that this page cannot run. The texts
    /// send the reader to the wallet host for a command.
    SignedOrigin,
}

impl DetailSurface<'_> {
    fn takes_decisions(self) -> bool {
        match self {
            Self::Loopback { decisions, .. } => decisions,
            Self::Remote => true,
            Self::SignedOrigin => false,
        }
    }
}

/// Renders the detail page of an entry for the listener `surface`.
///
/// Without decisions the page shows the card, notices and recorded consent, but
/// no button. A consent ceremony and a signed-origin inbox use it that way.
///
/// `view_digest_hex` is the view digest of the entry behind `view`, read from
/// the same store handle.
#[must_use]
pub fn render_detail_page_with(
    view: &PendingApprovalView,
    context: &stellar_agent_core::approval::ApprovalContext,
    csrf_hex: &str,
    consent: &ConsentState,
    view_digest_hex: Option<&str>,
    identity: &PageIdentity,
    surface: DetailSurface<'_>,
) -> String {
    let decisions = surface.takes_decisions();
    let approvable =
        decisions && kind_is_approvable(&view.summary) && !view.expired && !view.attested;
    let summary_html = render_summary_html(view);
    let context_html = render_context_header_html(context);
    let reason_html = reason_block(view.reason.as_deref());
    // The rule definition holds tables, which are not valid inside the `<dl>`
    // of the summary.
    let rule_proposal_extra_html = match &view.summary {
        ApprovalSummaryView::RuleProposal { definition, .. } => format!(
            "<div class=\"ruledef\">\n{}</div>",
            render_rule_proposal_definition_html(definition)
        ),
        _ => String::new(),
    };

    let kind_head = kind_head_html(view);
    let status_notice = status_notice_html(view, context, surface);

    let attested_block = match consent {
        ConsentState::Settled => {
            format!("<div class=\"attested\"><p>{APPROVED_MESSAGE}</p></div>")
        }
        ConsentState::SettledWithAttestation(attestation) => format!(
            "<div class=\"attested\">\n\
             <h2>Recorded attestation</h2>\n\
             <p>This approval was already recorded. Give this attestation to \
             your agent, which needs it to finish the request:</p>\n\
             <textarea class=\"output\" readonly rows=\"3\">{}</textarea>\n\
             </div>",
            html_escape(attestation)
        ),
        ConsentState::NotSettled => String::new(),
    };

    let actions = if approvable {
        format!(
            r#"<div class="actions" id="actions">
        <button class="btn approve" id="approve-btn" type="button">{}</button>
        <button class="btn reject" id="reject-btn" type="button">Reject</button>
      </div>
      <p class="caution" id="approve-note">Approve only if you expected this request. Nothing is signed until you decide.</p>"#,
            html_escape(approve_button_label(&view.summary))
        )
    } else if !decisions || view.attested || view.is_tombstone() {
        // A reject would change nothing on a settled entry.
        String::new()
    } else {
        // An expired entry and a passkey request can still be rejected.
        r#"<div class="actions" id="actions">
        <button class="btn reject" id="reject-btn" type="button">Reject</button>
      </div>"#
            .to_owned()
    };

    let expiry_line = render_expiry_html(view, false);

    let view_digest = if approvable { view_digest_hex } else { None };
    let data_island = json_data_island(&match surface {
        DetailSurface::Loopback {
            activity_csrf_hex, ..
        } => serde_json::json!({
            "nonce": view.approval_nonce,
            "csrf": csrf_hex,
            "activity_csrf": activity_csrf_hex,
            "approvable": approvable,
            "view_digest": view_digest,
        }),
        DetailSurface::Remote | DetailSurface::SignedOrigin => serde_json::json!({
            "nonce": view.approval_nonce,
            "csrf": csrf_hex,
            "approvable": approvable,
            "view_digest": view_digest,
        }),
    });
    let title = identity.page_title("Approval detail");
    let topbar = identity.topbar_html("Approvals");
    let back = if decisions {
        r#"<a class="back" href="/inbox">&larr; Back to inbox</a>"#
    } else {
        ""
    };

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{title}</title>
  <style>{BRAND_STYLE}{DETAIL_STYLE}</style>
</head>
<body>
{topbar}
  <main class="content">
    {back}
    <div class="decision">
      {kind_head}
      {status_notice}
{context_html}
{reason_html}{summary_html}
      {rule_proposal_extra_html}
      {expiry_line}
      {actions}
      {attested_block}
      <div class="result" id="result"></div>
    </div>
  </main>
  <script type="application/json" id="approval-data">{data_island}</script>
  <script src="/static/app-shared.js"></script>
  <script src="/static/app.js"></script>
</body>
</html>"#
    )
}

/// Which listener serves a consent page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ConsentPageMode {
    /// The persistent inbox; the page also offers a rejection.
    Inbox,
    /// The ceremony of one command; the page also offers to cancel it.
    OneShot,
}

/// Renders the consent page of a pending entry on a protected profile.
///
/// With an `intent` the page shows its lasting facts and its fee bound instead of
/// the envelope summary, whose simulated fee and sequence number can still
/// change. `intent_digest_hex` is the authenticated intent digest of an x402
/// payment.
///
/// `data` goes to `/static/mainnet-presence.js`, which starts the passkey
/// ceremony only on a trusted click.
#[must_use]
#[allow(
    clippy::too_many_arguments,
    reason = "the agent reference stays separate from the signed terms"
)]
pub(crate) fn render_presence_consent_page(
    view: &PendingApprovalView,
    context: &stellar_agent_core::approval::ApprovalContext,
    data: &serde_json::Value,
    intent_digest_hex: Option<&str>,
    intent: Option<&IntentView>,
    reference_text: Option<&str>,
    mode: ConsentPageMode,
    identity: &PageIdentity,
) -> String {
    let kind_head = kind_head_html(view);
    let context_html = render_context_header_html(context);
    let reason_html = reason_block(view.reason.as_deref());
    let summary_html = intent.map_or_else(
        || summary_with_reference(view, reference_text),
        |intent| render_intent_html(&view.approval_nonce, intent, reference_text),
    );
    let intent_html = intent_digest_hex.map_or_else(String::new, |digest| {
        format!(
            "<dl class=\"facts\">\n<dt>Intent digest</dt><dd><code>{}</code></dd>\n</dl>",
            html_escape(digest)
        )
    });
    let expiry_line = render_expiry_html(view, intent.is_some());
    let (back, topbar_label, second) = match mode {
        ConsentPageMode::Inbox => (
            r#"<a class="back" href="/inbox">&larr; Back to inbox</a>"#,
            "Approvals",
            r#"<button class="btn reject" id="presence-reject" type="button">Reject</button>"#,
        ),
        ConsentPageMode::OneShot => (
            "",
            "Protected consent",
            r#"<button class="btn reject" id="presence-cancel" type="button">Cancel</button>"#,
        ),
    };
    let data_island = json_data_island(data);
    let title = identity.page_title("Protected consent");
    let topbar = identity.topbar_html(topbar_label);
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{title}</title>
  <style>{BRAND_STYLE}{DETAIL_STYLE}</style>
</head>
<body>
{topbar}
  <main class="content">
    {back}
    <div class="decision">
      {kind_head}
{context_html}
{reason_html}{summary_html}
      {intent_html}
      {expiry_line}
      <div class="actions" id="actions">
        <button class="btn approve" id="presence-approve" type="button">Approve with passkey</button>
        {second}
      </div>
      <p class="caution" id="approve-note">Review this transaction and approve with a pinned passkey.</p>
      <div class="result" id="presence-result" role="status"></div>
    </div>
  </main>
  <script type="application/json" id="presence-data">{data_island}</script>
  <script src="/static/app-shared.js"></script>
  <script src="/static/mainnet-presence.js"></script>
</body>
</html>"#
    )
}

/// What the owner reads after a block, and on every later page of the request.
pub(crate) const BLOCKED_MESSAGE: &str = "Blocked. This request can no longer be approved.";

/// The page title covers every decision that closes a request.
pub(crate) const SETTLED_TITLE: &str = "This request is settled";
/// A settled approval alone cannot tell the owner whether a payment went through.
pub(crate) const SETTLED_MESSAGE: &str = "It was already approved, rejected, or used. The action may already be sent, so check its status.";

/// Adds the button that revokes the durable record of a pending entry.
///
/// The owner blocks a request with it: before an approval there is no consent
/// that a revocation could end.
pub(crate) fn with_revocation_control(page: &str, data: &serde_json::Value) -> String {
    let island = json_data_island(data);
    let control = format!(
        r#"<section class="revocation">
  <button class="btn" id="revoke-btn" type="button">Block this request</button>
  <p id="revoke-note">Reject and Block both refuse this request. Block also closes its record in the wallet, so that it can never be approved. Nothing is approved yet.</p>
  <div id="revoke-result" role="status"></div>
</section>
<script type="application/json" id="revoke-data">{island}</script>
<link rel="stylesheet" href="/static/revoke.css">
<script src="/static/revoke.js"></script>
"#
    );
    page.replace("</body>", &format!("{control}</body>"))
}

fn kind_head_html(view: &PendingApprovalView) -> String {
    let (kind_label, kind_is_passkey) = kind_pill(view);
    let kind_class = if kind_is_passkey { "kind warn" } else { "kind" };
    format!(
        r#"<div class="d-kind">
        <span class="{kind_class}">{}</span>
        <span class="d-origin">requested by your wallet agent</span>
      </div>"#,
        html_escape(&kind_label)
    )
}

/// The notice of an entry that cannot be approved; empty for a pending one.
///
/// An inconsistent entry says so first, even when consent is recorded. Rejection
/// is offered only where `surface` can post one. Only a protected profile has the
/// durable record that `approve revoke` ends.
fn status_notice_html(
    view: &PendingApprovalView,
    context: &stellar_agent_core::approval::ApprovalContext,
    surface: DetailSurface<'_>,
) -> Cow<'static, str> {
    let rejectable = surface.takes_decisions();
    let signed_origin = matches!(surface, DetailSurface::SignedOrigin);
    let notice = if matches!(view.summary, ApprovalSummaryView::Inconsistent { .. }) {
        if view.attested && context.requirements().is_protected() {
            return revocable_notice_html(view, context, signed_origin).into();
        } else if view.attested {
            INCONSISTENT_RECORDED_NOTICE
        } else if rejectable {
            INCONSISTENT_NOTICE
        } else {
            INCONSISTENT_CLOSED_NOTICE
        }
    } else if view.attested && matches!(surface, DetailSurface::Remote) {
        r#"<div class="notice">Already resolved &mdash; consent for this request is recorded.</div>"#
    } else if view.attested {
        r#"<div class="notice">Already resolved. Consent for this request is recorded.</div>"#
    } else if matches!(view.summary, ApprovalSummaryView::Rejected { .. }) {
        r#"<div class="notice">This request was rejected. Nothing was signed.</div>"#
    } else if matches!(view.summary, ApprovalSummaryView::Consumed { .. }) {
        r#"<div class="notice">This approval was already spent on a submission. There is nothing left to decide; ask the wallet what became of that transaction.</div>"#
    } else if view.expired && rejectable {
        r#"<div class="notice warn">This request has expired. It can only be rejected now.</div>"#
    } else if view.expired && signed_origin {
        r#"<div class="notice warn">This request has expired. Ask the agent for a new request.</div>"#
    } else if view.expired {
        r#"<div class="notice warn">This request has expired. Restart the command for a new request.</div>"#
    } else {
        ""
    };
    notice.into()
}

/// Renders the creation time and the approval deadline of an entry.
///
/// An entry that awaits a decision and shows an intent also gets its execution
/// window: the lifetime of the entry, capped at [`APPROVAL_EXECUTION_MAX_MS`].
/// A settled, expired or inconsistent entry keeps absolute times.
#[must_use]
pub fn render_expiry_html(view: &PendingApprovalView, renders_intent: bool) -> String {
    if !view.awaits_decision() || matches!(view.summary, ApprovalSummaryView::Inconsistent { .. }) {
        format!(
            r#"<p class="expiry" id="expiry-line" data-created-ms="{created}" data-expires-ms="{expires}" data-expiry-form="absolute">
        Created <b id="created-text">{created} (unix ms)</b>. Expiry:
        <b id="expires-text">{expires} (unix ms)</b>.</p>"#,
            created = view.created_at_unix_ms,
            expires = view.expires_at_unix_ms,
        )
    } else {
        let execution_line = if renders_intent {
            let window_seconds = view
                .expires_at_unix_ms
                .saturating_sub(view.created_at_unix_ms)
                .min(APPROVAL_EXECUTION_MAX_MS)
                / 1000;
            let minutes = window_seconds / 60;
            let seconds = window_seconds % 60;
            let minute_unit = if minutes == 1 { "minute" } else { "minutes" };
            let second_unit = if seconds == 1 { "second" } else { "seconds" };
            let window = match (minutes, seconds) {
                (0, seconds) => format!("{seconds} {second_unit}"),
                (minutes, 0) => format!("{minutes} {minute_unit}"),
                _ => format!("{minutes} {minute_unit} {seconds} {second_unit}"),
            };
            format!(
                "\n        <p class=\"expiry\" id=\"execution-minutes\">After approval, the action must run within {window}.</p>"
            )
        } else {
            String::new()
        };
        format!(
            r#"<p class="expiry" id="expiry-line" data-created-ms="{created}" data-expires-ms="{expires}" data-expiry-form="remaining">
        Created <b id="created-text">{created} (unix ms)</b>. Approve by
        <b id="expires-text">{expires} (unix ms)</b>.</p>{execution_line}"#,
            created = view.created_at_unix_ms,
            expires = view.expires_at_unix_ms,
        )
    }
}

/// The sentence that every approval surface shows for an inconsistent entry,
/// followed by the given texts.
macro_rules! inconsistent_message {
    ($($next:tt)*) => {
        concat!(
            "This request cannot be approved: what it shows does not match what it would authorize.",
            $($next)*
        )
    };
}

/// [`inconsistent_message`] as a notice of the detail page.
macro_rules! inconsistent_notice {
    ($($next:tt)*) => {
        concat!(
            r#"<div class="notice warn">"#,
            inconsistent_message!($($next)*),
            "</div>"
        )
    };
}

/// What a notice adds when consent is already recorded.
macro_rules! recorded_consent {
    () => {
        " Consent for it is already recorded, so it can no longer be rejected. The wallet may still use that consent until it expires."
    };
}

/// The sentence for an [`ApprovalSummaryView::Inconsistent`] entry.
///
/// A surface without a reject action adds what the person can do.
pub const INCONSISTENT_MESSAGE: &str = inconsistent_message!();

/// The answer to a decision on an inconsistent entry without a recorded consent.
pub(crate) const INCONSISTENT_REJECT_MESSAGE: &str = inconsistent_message!(" Reject it.");

/// The notice of an inconsistent entry without a recorded consent, on a page that
/// offers a rejection.
pub const INCONSISTENT_NOTICE: &str = inconsistent_notice!(" Reject it.");

/// The notice of an inconsistent entry without a recorded consent, on a page that
/// offers no rejection.
const INCONSISTENT_CLOSED_NOTICE: &str = inconsistent_notice!(" Prepare the request again.");

/// The notice of an inconsistent entry with a recorded consent.
///
/// A commit checks the bound transaction and not every shown term, so it can
/// still use the consent.
pub const INCONSISTENT_RECORDED_NOTICE: &str = inconsistent_notice!(recorded_consent!());

/// [`INCONSISTENT_RECORDED_NOTICE`] for a protected profile, with the command
/// that ends the consent.
///
/// A commit there reads the durable record and not this entry. The reader at a
/// signed origin may have no `stellar-agent` command at hand, so the notice says
/// where to run it.
fn revocable_notice_html(
    view: &PendingApprovalView,
    context: &stellar_agent_core::approval::ApprovalContext,
    signed_origin: bool,
) -> String {
    let command = format!(
        "stellar-agent approve revoke --id {} --profile {}",
        view.approval_nonce,
        shell_word(&context.profile_name)
    );
    format!(
        inconsistent_notice!(
            recorded_consent!(),
            " To end it now, run <code>{command}</code>{end}"
        ),
        command = escape_value(&command),
        end = if signed_origin {
            " on the wallet host."
        } else {
            "."
        }
    )
}

/// The label of a simulated fee: the commit refuses a charge whose fee differs
/// from the shown one.
pub const SIMULATED_FEE_NOTE: &str = "checked at commit";

/// The label of the kind pill, and whether the pill is amber.
///
/// Amber marks a request that no approval page can approve: a passkey request or
/// an inconsistent entry.
pub fn kind_pill(view: &PendingApprovalView) -> (String, bool) {
    match &view.summary {
        ApprovalSummaryView::Payment { .. } => ("PAYMENT".to_owned(), false),
        ApprovalSummaryView::X402Payment { .. } => ("X402 PAYMENT".to_owned(), false),
        ApprovalSummaryView::Trustline { .. } => ("TRUSTLINE".to_owned(), false),
        ApprovalSummaryView::Claim { .. } => ("CLAIM".to_owned(), false),
        ApprovalSummaryView::MppCharge { .. } => ("CHARGE".to_owned(), false),
        ApprovalSummaryView::RuleProposal { .. } => ("RULE PROPOSAL".to_owned(), false),
        ApprovalSummaryView::SignWithPasskey { .. }
        | ApprovalSummaryView::RegisterPasskey { .. } => ("PASSKEY".to_owned(), true),
        ApprovalSummaryView::ToolsetFirstInvokeGate { .. } => ("TOOLSET GATE".to_owned(), false),
        ApprovalSummaryView::TrustlineClawbackOptIn { .. } => ("CLAWBACK OPT-IN".to_owned(), false),
        ApprovalSummaryView::Inconsistent { .. } => ("INCONSISTENT".to_owned(), true),
        ApprovalSummaryView::Rejected { .. } => ("REJECTED".to_owned(), false),
        ApprovalSummaryView::Consumed { outcome, .. } => {
            (format!("SPENT ({})", outcome.to_uppercase()), false)
        }
        _ => (view.kind_name.to_uppercase(), false),
    }
}

/// The label of the approve button, which names what is approved.
pub fn approve_button_label(summary: &ApprovalSummaryView) -> &'static str {
    match summary {
        ApprovalSummaryView::Payment { .. } | ApprovalSummaryView::X402Payment { .. } => {
            "Approve payment"
        }
        ApprovalSummaryView::Trustline { .. } => "Approve trustline",
        ApprovalSummaryView::Claim { .. } => "Approve claim",
        ApprovalSummaryView::MppCharge { .. } => "Approve charge",
        ApprovalSummaryView::RuleProposal { .. } => "Approve rule proposal",
        ApprovalSummaryView::ToolsetFirstInvokeGate { .. } => "Approve toolset access",
        ApprovalSummaryView::TrustlineClawbackOptIn { .. } => "Approve opt-in",
        _ => "Approve",
    }
}

/// Renders the profile, network, endpoint and signer above an approval summary.
#[must_use]
pub fn render_context_header_html(
    context: &stellar_agent_core::approval::ApprovalContext,
) -> String {
    let mut html = String::from("<dl class=\"facts approval-context\">\n");
    for (label, value) in [
        ("Profile", context.profile_name.as_str()),
        ("Network", context.chain_id.as_str()),
        ("Endpoint", context.endpoint_host.as_str()),
        (
            "Signer",
            context
                .signer_account
                .as_deref()
                .unwrap_or("(not enrolled)"),
        ),
    ] {
        html.push_str(&format!(
            "<dt>{}</dt><dd>{}</dd>\n",
            label,
            escape_value(value)
        ));
    }
    html.push_str("</dl>\n");
    html
}

fn fact_row(label: &str, value: &str) -> String {
    format!(
        "        <dt>{}</dt><dd>{}</dd>\n",
        html_escape(label),
        escape_value(value)
    )
}

fn reason_block(reason: Option<&str>) -> String {
    reason.map_or_else(String::new, |reason| {
        format!(
            "      <dl class=\"facts\">\n{}      </dl>\n",
            fact_row("Reason", reason)
        )
    })
}

fn facts_block(nonce: &str, rows: &str, reference_text: Option<&str>) -> String {
    let reference =
        reference_text.map_or_else(String::new, |text| fact_row(AGENT_REFERENCE_LABEL, text));
    format!(
        "      <dl class=\"facts\">\n{rows}{reference}{}      </dl>\n",
        fact_row("Approval ID", nonce)
    )
}

/// The amount headline of a classic amount, in units and in stroops.
///
/// [`StellarAmount`] applies the seven decimals of the protocol. The asset code
/// never changes the scale.
fn amount_headline(amount_stroops: i64, asset: &str) -> String {
    format!(
        "      <div class=\"d-amount\">{} {} <small>{} stroops</small></div>\n",
        html_escape(&StellarAmount::from_stroops(amount_stroops).as_xlm_decimal_string()),
        escape_value(asset_code(asset)),
        amount_stroops
    )
}

/// An address block. The value is shown in full, so a caller that has only a
/// redacted address passes that.
fn address_block(label: &str, value: &str) -> String {
    format!(
        "      <div class=\"addr-label\">{}</div>\n      <div class=\"addr\">{}</div>\n",
        html_escape(label),
        escape_value(value)
    )
}

/// The base account of a muxed destination, or nothing for any other destination.
fn base_account_block(base: Option<&str>) -> String {
    base.map(|base| address_block("Base account", base))
        .unwrap_or_default()
}

fn trustline_headline(code: &str, removal: bool) -> String {
    let action = if removal { "Remove" } else { "Add or change" };
    format!(
        "      <div class=\"d-amount\">{action} {} trustline</div>\n",
        escape_value(code)
    )
}

/// Renders the terms of the intent that an entry signs.
///
/// The view holds only facts that last until the submission, so it shows no
/// sequence number and no simulated fee. The destination, issuer or balance ID is
/// shown in full. The asset and the memo come first in the grid, as in
/// [`render_summary_html`].
pub(crate) fn render_intent_html(
    nonce: &str,
    intent: &IntentView,
    reference_text: Option<&str>,
) -> String {
    let (kind, headline, address, asset, operation) = match intent.payload() {
        IntentPayloadView::Pay {
            destination,
            asset,
            amount_stroops,
        } => (
            "Payment",
            amount_headline(*amount_stroops, asset),
            format!(
                "{}{}",
                address_block("Destination", destination),
                base_account_block(
                    stellar_agent_core::payment_accounts::PaymentAccount::parse(destination)
                        .ok()
                        .filter(|account| account.muxed_id().is_some())
                        .as_ref()
                        .map(stellar_agent_core::payment_accounts::PaymentAccount::base_account)
                )
            ),
            fact_row("Asset", asset),
            fact_row("Amount (stroops)", &amount_stroops.to_string()),
        ),
        IntentPayloadView::CreateAccount {
            destination,
            asset,
            starting_balance_stroops,
        } => (
            "Create account",
            amount_headline(*starting_balance_stroops, asset),
            address_block("New account", destination),
            fact_row("Asset", asset),
            fact_row(
                "Starting balance (stroops)",
                &starting_balance_stroops.to_string(),
            ),
        ),
        IntentPayloadView::Trustline {
            issuer,
            code,
            limit,
            limit_stroops,
        } => (
            "Trustline",
            trustline_headline(code, *limit_stroops == 0),
            address_block("Issuer", issuer),
            fact_row("Asset code", code),
            fact_row("Limit", limit),
        ),
        IntentPayloadView::Claim {
            balance_id_strkey,
            asset,
            amount_stroops,
            claimant,
        } => (
            "Claim",
            amount_headline(*amount_stroops, asset),
            address_block("Balance id (ledger entry)", balance_id_strkey),
            fact_row("Asset (ledger entry)", asset),
            [
                fact_row(
                    "Amount (stroops, ledger entry)",
                    &amount_stroops.to_string(),
                ),
                fact_row("Claimant (selected source in ledger entry)", claimant),
            ]
            .concat(),
        ),
        IntentPayloadView::ContractPay {
            destination,
            asset,
            amount_stroops,
            explicit_inclusion_bid_stroops,
        } => (
            "Contract payment",
            amount_headline(*amount_stroops, asset),
            address_block("Destination", destination),
            fact_row("Asset", asset),
            [
                fact_row("Amount (stroops)", &amount_stroops.to_string()),
                fact_row(
                    "Inclusion bid (stroops)",
                    &explicit_inclusion_bid_stroops
                        .map_or_else(|| "chosen by the wallet".to_owned(), |bid| bid.to_string()),
                ),
            ]
            .concat(),
        ),
    };
    let rows = [
        asset,
        fact_row("Memo", &intent.memo().display()),
        operation,
        fact_row("Kind", kind),
        fact_row("Network", intent.chain_id()),
        fact_row("Source", intent.source()),
        fact_row(
            if matches!(intent.payload(), IntentPayloadView::ContractPay { .. }) {
                "Total fee cap (stroops)"
            } else {
                "Fee cap per operation (stroops)"
            },
            &intent.fee_at_most_stroops().to_string(),
        ),
        fact_row("Policy digest", intent.policy_digest_short()),
    ]
    .concat();
    format!(
        "{headline}{address}{}",
        facts_block(nonce, &rows, reference_text)
    )
}

/// Renders the terms of an entry from its view.
///
/// A payment shows its amount in units and in stroops, so the operator can
/// compare it with the CLI and the audit record. The asset and the memo come
/// first in the grid, because the owner compares them with what they asked for.
/// The nonce comes last: it is only the handle that the CLI prints. A payment
/// destination is shown in full; an address that the view redacts stays redacted.
///
/// An entry whose envelope does not decode, or does not match its terms, is an
/// [`ApprovalSummaryView::Inconsistent`] view and shows the reason.
pub fn render_summary_html(view: &PendingApprovalView) -> String {
    summary_with_reference(view, None)
}

fn summary_with_reference(view: &PendingApprovalView, reference_text: Option<&str>) -> String {
    let facts = |rows: &str| facts_block(&view.approval_nonce, rows, reference_text);

    match &view.summary {
        ApprovalSummaryView::X402Payment {
            payee,
            amount,
            asset,
            home_domain,
        } => {
            let mut rows = fact_row("Amount (token base units)", amount);
            rows.push_str(&fact_row("Token contract", asset));
            rows.push_str(&fact_row(
                "Home domain",
                home_domain.as_deref().unwrap_or("Unauthenticated"),
            ));
            format!("{}{}", address_block("Recipient", payee), facts(&rows))
        }
        ApprovalSummaryView::Payment {
            source,
            to,
            to_base,
            amount_stroops,
            asset,
            dest_asset,
            dest_amount_stroops,
            memo,
            fee_stroops,
            seq_num,
            inclusion_fee_stroops,
            resource_fee_stroops,
        } => {
            let mut rows = fact_row("Asset", asset);
            rows.push_str(&fact_row("Memo", &memo.display()));
            if let (Some(dest_asset), Some(dest_amount)) = (dest_asset, dest_amount_stroops) {
                rows.push_str(&fact_row(
                    "Path payment",
                    "the source pays at most the amount above",
                ));
                rows.push_str(&fact_row("Destination receives asset", dest_asset));
                rows.push_str(&fact_row(
                    "Destination receives at least (stroops)",
                    &dest_amount.to_string(),
                ));
            }
            rows.push_str(&fact_row("Source", source));
            rows.push_str(&fact_row(
                "Simulated fee (stroops)",
                &fee_stroops.to_string(),
            ));
            for (label, part) in [
                ("Inclusion fee (stroops)", inclusion_fee_stroops),
                ("Resource fee (stroops)", resource_fee_stroops),
            ] {
                if let Some(part) = part {
                    rows.push_str(&fact_row(label, &part.to_string()));
                }
            }
            rows.push_str(&fact_row("Simulated seq num", &seq_num.to_string()));
            if let Some(consent) = &view.sac_fee_consent {
                rows.push_str(&fact_row(
                    "Total fee cap (stroops)",
                    &consent.total_cap_stroops.to_string(),
                ));
                rows.push_str(&fact_row("Fee cap origin", consent.origin));
            }
            format!(
                "{}{}{}{}",
                amount_headline(*amount_stroops, asset),
                address_block("Destination", to),
                base_account_block(to_base.as_deref()),
                facts(&rows)
            )
        }
        ApprovalSummaryView::Trustline {
            holder,
            asset_code,
            asset_issuer,
            limit_stroops,
            fee_stroops,
            seq_num,
            memo,
        } => {
            let limit = format_trustline_limit(*limit_stroops, asset_code);
            let mut rows = fact_row("Limit", &limit);
            rows.push_str(&fact_row("Issuer", asset_issuer));
            rows.push_str(&fact_row("Memo", &memo.display()));
            rows.push_str(&fact_row("Source", holder));
            rows.push_str(&fact_row(
                "Simulated fee (stroops)",
                &fee_stroops.to_string(),
            ));
            rows.push_str(&fact_row("Simulated seq num", &seq_num.to_string()));
            format!(
                "{}{}{}",
                trustline_headline(asset_code, *limit_stroops == Some(0)),
                address_block("Account", holder),
                facts(&rows)
            )
        }
        ApprovalSummaryView::Claim {
            balance_id_strkey,
            source,
            fee_stroops,
            seq_num,
            memo,
        } => {
            let mut rows = fact_row("Amount", CLAIM_VALUE_NOTE);
            rows.push_str(&fact_row("Asset", CLAIM_VALUE_NOTE));
            rows.push_str(&fact_row("Memo", &memo.display()));
            rows.push_str(&fact_row("Source", source));
            rows.push_str(&fact_row(
                "Simulated fee (stroops)",
                &fee_stroops.to_string(),
            ));
            rows.push_str(&fact_row("Simulated seq num", &seq_num.to_string()));
            format!(
                "{}{}",
                address_block("Balance id", balance_id_strkey),
                facts(&rows)
            )
        }
        ApprovalSummaryView::Inconsistent {
            original_kind_name,
            reason,
        } => {
            let mut rows = fact_row("Kind", ApprovalKind::shown_name(original_kind_name));
            rows.push_str(&fact_row("Reason", reason));
            facts(&rows)
        }
        ApprovalSummaryView::SignWithPasskey {
            smart_account_redacted,
            rule_ids,
            rp_id,
        }
        | ApprovalSummaryView::RegisterPasskey {
            smart_account_redacted,
            rule_ids,
            rp_id,
        } => {
            let mut rows = String::new();
            rows.push_str(&fact_row("Rule ids", &format!("{rule_ids:?}")));
            rows.push_str(&fact_row("RP id", rp_id));
            format!(
                "{}{}",
                address_block("Smart account", smart_account_redacted),
                facts(&rows)
            )
        }
        ApprovalSummaryView::ToolsetFirstInvokeGate {
            toolset_name,
            install_id,
            package_version,
            package_shasum_short,
            capability,
            destination,
            destination_base,
            asset,
            amount_min_stroops,
            amount_max_stroops,
            ..
        } => {
            let mut rows = String::new();
            rows.push_str(&fact_row("Toolset", toolset_name));
            rows.push_str(&fact_row("Version", package_version));
            rows.push_str(&fact_row("Package SHA-256", package_shasum_short));
            rows.push_str(&fact_row("Install identity", install_id));
            rows.push_str(&fact_row("Capability", capability));
            rows.push_str(&fact_row("Asset", asset));
            rows.push_str(&fact_row(
                "Amount min (stroops)",
                &amount_min_stroops.to_string(),
            ));
            rows.push_str(&fact_row(
                "Amount max (stroops)",
                &amount_max_stroops.to_string(),
            ));
            format!(
                "{}{}{}",
                address_block("Destination", destination),
                base_account_block(destination_base.as_deref()),
                facts(&rows)
            )
        }
        ApprovalSummaryView::TrustlineClawbackOptIn {
            network,
            code,
            asset_issuer,
        } => {
            let mut rows = String::new();
            rows.push_str(&fact_row("Network", network));
            rows.push_str(&fact_row("Asset code", code));
            format!("{}{}", address_block("Issuer", asset_issuer), facts(&rows))
        }
        ApprovalSummaryView::RuleProposal {
            smart_account_redacted,
            chain_id,
            proposal_sha256_hex,
            ..
        } => {
            let mut rows = String::new();
            rows.push_str(&fact_row("Chain ID", chain_id));
            rows.push_str(&fact_row("Proposal digest", proposal_sha256_hex));
            format!(
                "{}{}",
                address_block("Smart account", smart_account_redacted),
                facts(&rows)
            )
        }
        ApprovalSummaryView::MppCharge {
            profile,
            chain_id,
            payer_redacted,
            transport,
            authority,
            target,
            amount,
            currency,
            recipient_redacted,
            challenge_expires_at_unix,
            simulated_fee_stroops,
        } => {
            // The amount stays in base units of the token contract. The wallet
            // does not know the token's decimals here, and a seven-decimal
            // reading could state a value that the operator does not authorize.
            let mut rows = String::new();
            rows.push_str(&fact_row("Profile", profile));
            rows.push_str(&fact_row("Network", chain_id));
            rows.push_str(&fact_row("Payer", payer_redacted));
            rows.push_str(&fact_row("Transport", transport));
            rows.push_str(&fact_row("Authority", authority));
            rows.push_str(&fact_row("Target", target));
            rows.push_str(&fact_row("Token contract", currency));
            rows.push_str(&fact_row(
                "Challenge expires (Unix)",
                &challenge_expires_at_unix.to_string(),
            ));
            rows.push_str(&fact_row(
                &format!("Simulated fee (stroops, {SIMULATED_FEE_NOTE})"),
                &simulated_fee_stroops.to_string(),
            ));
            format!(
                "      <div class=\"d-amount\">{} <small>base units of the token contract</small></div>\n{}{}",
                escape_value(amount),
                address_block("Recipient", recipient_redacted),
                facts(&rows)
            )
        }
        ApprovalSummaryView::Rejected { original_kind_name } => facts(&fact_row(
            "Rejected kind",
            ApprovalKind::shown_name(original_kind_name),
        )),
        ApprovalSummaryView::Consumed {
            original_kind_name,
            tx_hash_redacted,
            outcome,
        } => {
            let mut rows = fact_row("Spent kind", ApprovalKind::shown_name(original_kind_name));
            rows.push_str(&fact_row("Outcome", outcome));
            // Not always a transaction hash: an x402 payment, a rule proposal or an
            // MPP charge is spent on a digest.
            rows.push_str(&fact_row("Reference", tx_hash_redacted));
            facts(&rows)
        }
        // `ApprovalSummaryView` is `#[non_exhaustive]`: a kind added later
        // shows this placeholder.
        _ => facts("        <dt>Summary</dt><dd>(unrecognised kind)</dd>\n"),
    }
}

/// What a claim summary says for its asset and amount: the signed transaction
/// names the balance only by its ID.
const CLAIM_VALUE_NOTE: &str = "not part of the signed claim transaction";

/// Escapes an untrusted value for HTML.
///
/// [`escape_untrusted_text`] first makes control and direction-override
/// characters visible, so a value cannot reorder or hide text on the page. The
/// CLI prompt uses the same function.
#[must_use]
pub fn escape_value(value: &str) -> String {
    html_escape(&escape_untrusted_text(value))
}

/// Renders the full rule definition of a rule proposal, for both approval
/// surfaces.
///
/// It shows each external signer with its full public key, each delegated
/// signer with its address, and each policy with its parameters. Account-wide
/// authority and each verifier override get a warning. The operator can compare
/// these values with the ones bound into the proposal digest.
#[must_use]
pub fn render_rule_proposal_definition_html(definition: &ContextRuleProposalSnapshot) -> String {
    let mut s = String::new();

    match &definition.context_type {
        RuleProposalContextType::Default => {
            s.push_str(
                "  <p class=\"warning\"><strong>WARNING:</strong> Default context grants \
                 ACCOUNT-WIDE AUTHORITY — this rule authorizes ANY contract invocation, \
                 not a scoped subset.</p>\n",
            );
        }
        RuleProposalContextType::CallContract { contract } => {
            s.push_str(&format!(
                "  <p>Context: CallContract {}</p>\n",
                escape_value(contract)
            ));
        }
        RuleProposalContextType::CreateContract { wasm_hash_hex } => {
            s.push_str(&format!(
                "  <p>Context: CreateContract (wasm hash) {}</p>\n",
                escape_value(wasm_hash_hex)
            ));
        }
        // An unknown context type is shown by its debug form instead of being
        // hidden.
        other => {
            s.push_str(&format!(
                "  <p>Context: (unrecognized: {})</p>\n",
                escape_value(&format!("{other:?}"))
            ));
        }
    }

    s.push_str(&format!(
        "  <p>Rule name: {}</p>\n",
        escape_value(&definition.name)
    ));
    let expiry = match definition.valid_until {
        Some(ledger) => format!("expires at ledger {ledger}"),
        None => "permanent (no expiry)".to_owned(),
    };
    s.push_str(&format!("  <p>Expiry: {}</p>\n", html_escape(&expiry)));

    s.push_str("  <h3>Signers</h3>\n  <table>\n");
    s.push_str(
        "    <tr><th>#</th><th>Kind</th><th>Address / verifier</th><th>Pubkey (hex)</th><th></th></tr>\n",
    );
    for (idx, signer) in definition.signers.iter().enumerate() {
        let (kind_label, address_cell, pubkey_cell) = match signer.kind {
            RuleProposalSignerKind::Delegated => (
                "Delegated",
                signer.address.as_deref().unwrap_or("<missing>").to_owned(),
                "—".to_owned(),
            ),
            RuleProposalSignerKind::External => (
                "External",
                signer.verifier.as_deref().unwrap_or("<missing>").to_owned(),
                // The full public key, because a prefix cannot be compared with
                // the signer bytes in the proposal digest.
                signer
                    .pubkey_data
                    .as_deref()
                    .map(hex::encode)
                    .unwrap_or_else(|| "<none>".to_owned()),
            ),
        };
        let proposer_tag = if signer.is_proposer {
            "<strong>PROPOSER</strong>"
        } else {
            ""
        };
        s.push_str(&format!(
            "    <tr><td>{idx}</td><td>{}</td><td>{}</td><td>{}</td><td>{proposer_tag}</td></tr>\n",
            html_escape(kind_label),
            escape_value(&address_cell),
            escape_value(&pubkey_cell),
        ));
    }
    s.push_str("  </table>\n");

    if definition.policies.is_empty() {
        s.push_str("  <p>Policies: (none)</p>\n");
    } else {
        s.push_str("  <h3>Policies</h3>\n  <table>\n");
        s.push_str("    <tr><th>#</th><th>Policy contract</th><th>Params</th></tr>\n");
        for (idx, policy) in definition.policies.iter().enumerate() {
            // The decoder recognizes only the shape of the parameters. They
            // name no token, so the XLM unit is right only for a limit on XLM.
            let detail = match try_decode_spending_limit_params(&policy.params_xdr_b64) {
                Some(decoded) => match i64::try_from(decoded.limit_stroops) {
                    Ok(stroops_i64) => format!(
                        "spending-limit: {} XLM ({} stroops) / {} ledgers",
                        StellarAmount::from_stroops(stroops_i64).as_xlm_decimal_string(),
                        decoded.limit_stroops,
                        decoded.period_ledgers
                    ),
                    Err(_) => format!(
                        "spending-limit: {} stroops / {} ledgers",
                        decoded.limit_stroops, decoded.period_ledgers
                    ),
                },
                // An unrecognized policy shows its raw parameters, because the
                // operator attests them too.
                None => format!("(raw XDR params) {}", policy.params_xdr_b64),
            };
            s.push_str(&format!(
                "    <tr><td>{idx}</td><td>{}</td><td>{}</td></tr>\n",
                escape_value(&policy.policy_address),
                escape_value(&detail),
            ));
        }
        s.push_str("  </table>\n");
    }

    s.push_str(&format!(
        "  <p>Auth rule IDs: {}</p>\n",
        html_escape(&format!("{:?}", definition.auth_rule_ids))
    ));

    if definition.accept_mutable_verifier {
        s.push_str(
            "  <p class=\"warning\"><strong>WARNING:</strong> accept_mutable_verifier is \
             set — a mutable verifier/policy contract will NOT block install.</p>\n",
        );
    }
    if definition.accept_unknown_verifier {
        s.push_str(
            "  <p class=\"warning\"><strong>WARNING:</strong> accept_unknown_verifier is \
             set — an unrecognized verifier/policy wasm hash will NOT block install.</p>\n",
        );
    }

    s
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
    const OTHER_G: &str = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN";
    const USDC_ISSUER_G: &str = "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5";

    use super::*;
    use stellar_agent_core::approval::{
        ApprovalKind, DEFAULT_TTL_MS, PendingApproval, PendingApprovalStore, fixtures,
        process_uid_for_attestation,
    };
    use stellar_agent_loopback_http::brand::TRUST_LINE_LOOPBACK;
    use tempfile::TempDir;

    fn test_context() -> stellar_agent_core::approval::ApprovalContext {
        let profile = stellar_agent_core::profile::schema::Profile::builder_testnet(
            "svc", "default", "nonce", "default",
        )
        .build();
        stellar_agent_core::approval::ApprovalContext::from_profile("render-test", &profile)
    }

    const NOW_MS: u64 = 1_700_000_000_000;

    /// The identity a deployment that configured nothing serves.
    fn neutral() -> PageIdentity {
        PageIdentity::neutral()
    }

    /// A deployment that configured a display name and left the mark off.
    fn named() -> PageIdentity {
        PageIdentity::new(Some("Acme Ops"), false)
    }

    /// A deployment that turned the project mark on as well.
    fn marked() -> PageIdentity {
        PageIdentity::new(Some("Acme Ops"), true)
    }

    /// The mark's neutral-mouth path data, which appears in no other markup on
    /// any page. Asserting on it rather than on the whole SVG keeps the pin
    /// honest if the mark's wrapper attributes ever change.
    const MARK_PATH_DATA: &str = r##"d="M40 84 Q60 100 80 84""##;

    /// Build a payment view via a real store snapshot, with a memo carrying a
    /// `<script>` breakout attempt to exercise HTML escaping.
    fn payment_view(dir: &TempDir, attested: bool, snapshot_at: u64) -> PendingApprovalView {
        let mut store = PendingApprovalStore::open(dir.path().join("default.toml")).unwrap();
        let entry = fixtures::payment_pending(
            SOURCE_G,
            DEST_G,
            "XLM",
            2_500_000,
            Some("<script>alert(1)</script>"),
            100,
            7,
            process_uid_for_attestation().unwrap(),
            DEFAULT_TTL_MS,
        );
        let nonce = entry.approval_nonce.clone();
        store.insert(entry, NOW_MS).unwrap();
        if attested {
            store
                .record_attestation(
                    &nonce,
                    [0x11u8; 32],
                    stellar_agent_core::approval::AttestedApprover::Local,
                )
                .unwrap();
        }
        store.snapshot(snapshot_at).into_iter().next().unwrap()
    }

    /// A bidirectional override inside a rendered value is neutralized.
    ///
    /// U+202E reverses the rendering of everything after it: a memo or asset
    /// code carrying one makes the operator read a different destination or
    /// amount than the one being signed, while the page's HTML stays perfectly
    /// well-formed. Every such code point becomes U+FFFD, which is visible.
    #[test]
    fn html_escape_neutralises_bidi_and_invisible_format_controls() {
        for control in [
            '\u{061C}', '\u{200B}', '\u{200E}', '\u{200F}', '\u{202A}', '\u{202E}', '\u{2066}',
            '\u{2069}', '\u{FEFF}',
        ] {
            let escaped = html_escape(&format!("a{control}b"));
            assert_eq!(
                escaped, "a\u{FFFD}b",
                "U+{:04X} must be replaced with U+FFFD",
                control as u32
            );
        }
        // Ordinary text, including non-ASCII, is untouched.
        assert_eq!(html_escape("a\u{00E9}\u{4E2D}b"), "a\u{00E9}\u{4E2D}b");
    }

    /// A memo carrying U+202E and U+202C reaches the page as visible escapes,
    /// with no raw override character anywhere in the response.
    #[test]
    #[serial_test::serial]
    fn detail_page_neutralises_a_bidi_override_in_a_memo() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let dir = TempDir::new().unwrap();
        let mut store = PendingApprovalStore::open(dir.path().join("default.toml")).unwrap();
        let entry = fixtures::payment_pending(
            SOURCE_G,
            DEST_G,
            "XLM",
            1_000,
            Some("pay \u{202E}MLX 000001\u{202C} now"),
            100,
            1,
            process_uid_for_attestation().unwrap(),
            DEFAULT_TTL_MS,
        );
        store.insert(entry, NOW_MS).unwrap();
        let view = store.snapshot(NOW_MS).into_iter().next().unwrap();

        let html = render_detail_page(
            &view,
            &test_context(),
            &"c".repeat(64),
            &"d".repeat(64),
            &ConsentState::NotSettled,
            None,
            &neutral(),
        );
        assert!(
            !html.contains('\u{202E}'),
            "no raw right-to-left override may reach the page"
        );
        assert!(
            html.contains("pay \\u{202e}MLX 000001\\u{202c} now"),
            "the override must render as a visible escape: {html}"
        );
    }

    #[test]
    fn html_escape_neutralises_tags() {
        assert_eq!(html_escape("a<b>&\"'"), "a&lt;b&gt;&amp;&quot;&#x27;");
    }

    #[test]
    fn session_bootstrap_page_carries_the_proof_only_in_its_island() {
        let proof = "ab".repeat(32);
        for (purpose, next, key) in [
            (
                crate::auth::SessionPurpose::Inbox,
                "/inbox",
                "stellar-agent-approval-session-proof",
            ),
            (
                crate::auth::SessionPurpose::OperatorEnroll,
                "/enroll",
                "stellar-agent-operator-enroll-session-proof",
            ),
        ] {
            let html = render_session_bootstrap_page(&proof, purpose).unwrap();
            assert_eq!(html.matches(&proof).count(), 1, "{html}");
            let open = r#"<script type="application/json" id="session-bootstrap-data">"#;
            let start = html.find(open).unwrap() + open.len();
            let end = start + html[start..].find("</script>").unwrap();
            let island: serde_json::Value = serde_json::from_str(&html[start..end]).unwrap();
            assert_eq!(island["proof"], proof);
            assert_eq!(island["next"], next);
            assert_eq!(island["storageKey"], key);
            assert!(html.contains(r#"<script src="/static/session-bootstrap.js"></script>"#));
            assert!(html.contains(r#"<meta name="referrer" content="no-referrer">"#));
            assert!(!html.contains("http://"));
            assert!(!html.contains("https://"));
            // The only executable script is the same-origin file.
            assert_eq!(html.matches("<script").count(), 2);
        }
    }

    /// Each island a server renders on its bootstrap page carries the
    /// (storageKey, next) pair `web/testdata/bootstrap_islands.json` lists,
    /// which the node test runs `session-bootstrap.js` against.
    #[test]
    fn every_bootstrap_island_matches_the_shared_list() {
        use crate::auth::SessionPurpose;
        let listed: Vec<serde_json::Value> =
            serde_json::from_str(include_str!("web/testdata/bootstrap_islands.json")).unwrap();
        let proof = "cd".repeat(32);
        let purposes = [
            ("inbox", SessionPurpose::Inbox),
            ("operator_enroll", SessionPurpose::OperatorEnroll),
            (
                "mainnet_approval_enroll",
                SessionPurpose::PresenceApprovalEnroll,
            ),
            ("mainnet_presence", SessionPurpose::Presence),
        ];
        assert_eq!(listed.len(), purposes.len());
        for (entry, (name, purpose)) in listed.iter().zip(purposes) {
            assert_eq!(entry["purpose"], name);
            let next = entry["next"].as_str().unwrap();
            let html = match purpose.landing_path() {
                Some(_) => render_session_bootstrap_page(&proof, purpose).unwrap(),
                None => {
                    let nonce = next.strip_prefix("/approval/").unwrap();
                    assert_eq!(nonce.len(), 22, "{name}");
                    render_session_bootstrap_destination(
                        &proof,
                        purpose,
                        &crate::presence::one_shot_destination(nonce),
                    )
                }
            };
            let open = r#"<script type="application/json" id="session-bootstrap-data">"#;
            let start = html.find(open).unwrap() + open.len();
            let end = start + html[start..].find("</script>").unwrap();
            let island: serde_json::Value = serde_json::from_str(&html[start..end]).unwrap();
            assert_eq!(island["storageKey"], entry["storageKey"], "{name}");
            assert_eq!(island["next"], entry["next"], "{name}");
            assert_eq!(island["proof"], proof, "{name}");
        }
        assert_eq!(
            render_session_bootstrap_page(&proof, SessionPurpose::Presence),
            None
        );
    }

    /// The mainnet consent page is the detail card under the brand
    /// stylesheet: the summary and context the detail page renders, the
    /// intent digest when given, the island escaped, and the decisions of
    /// its listener beside the passkey button.
    #[test]
    #[serial_test::serial]
    fn presence_consent_page_shares_the_detail_card() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let dir = TempDir::new().unwrap();
        let view = payment_view(&dir, false, NOW_MS);
        let context = test_context();
        let data = serde_json::json!({"nonce": view.approval_nonce, "note": "</script><b>"});
        for (mode, present, absent) in [
            (ConsentPageMode::Inbox, "presence-reject", "presence-cancel"),
            (
                ConsentPageMode::OneShot,
                "presence-cancel",
                "presence-reject",
            ),
        ] {
            let html = render_presence_consent_page(
                &view,
                &context,
                &data,
                Some("ab12"),
                None,
                None,
                mode,
                &marked(),
            );
            assert_eq!(html.matches(BRAND_STYLE).count(), 1, "{mode:?}");
            assert!(html.contains(DETAIL_STYLE), "{mode:?}");
            assert!(html.contains(&render_summary_html(&view)), "{mode:?}");
            assert!(
                html.contains(&render_context_header_html(&context)),
                "{mode:?}"
            );
            assert!(html.contains(&kind_head_html(&view)), "{mode:?}");
            assert!(html.contains(&render_expiry_html(&view, false)), "{mode:?}");
            assert!(
                !html.contains("After approval, the action must run within"),
                "{mode:?}"
            );
            assert!(html.contains("<dt>Intent digest</dt><dd><code>ab12</code></dd>"));
            assert!(html.contains(r#"id="presence-approve""#));
            assert!(html.contains("Approve with passkey"));
            assert!(html.contains("Protected consent"));
            assert!(!html.contains("Mainnet consent"));
            assert!(include_str!("web/presence.js").contains("Protected consent"));
            assert!(!include_str!("web/presence.js").contains("Mainnet consent"));
            assert!(html.contains(&format!(r#"id="{present}""#)), "{mode:?}");
            assert!(!html.contains(&format!(r#"id="{absent}""#)), "{mode:?}");
            assert!(html.contains("Review this transaction and approve with a pinned passkey."));
            assert!(!html.contains("</script><b>"), "{mode:?}");
            assert!(html.contains(r#"<script src="/static/app-shared.js"></script>"#));
            assert!(html.contains(r#"<script src="/static/mainnet-presence.js"></script>"#));
            assert_eq!(
                html.contains("Back to inbox"),
                mode == ConsentPageMode::Inbox,
                "{mode:?}"
            );
        }
        let html = render_presence_consent_page(
            &view,
            &context,
            &data,
            None,
            None,
            None,
            ConsentPageMode::OneShot,
            &neutral(),
        );
        assert!(!html.contains("Intent digest"));
    }

    /// A classic intent from its JSON transport form, as the intent module
    /// validates it.
    #[test]
    #[serial_test::serial]
    fn contract_consent_shows_full_destination_and_fees() {
        use stellar_agent_core::approval::{IntentAsset, IntentView};
        use stellar_agent_core::profile::caip2::Caip2;
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let entry = fixtures::sac_payment_pending(Caip2::Testnet, IntentAsset::Native);
        let dir = tempfile::TempDir::new().unwrap();
        let mut store = stellar_agent_core::approval::PendingApprovalStore::open(
            dir.path().join("contract.toml"),
        )
        .unwrap();
        store
            .insert(entry.clone(), entry.created_at_unix_ms)
            .unwrap();
        let view = store.snapshot(entry.created_at_unix_ms).remove(0);
        let mut context = test_context();
        context.profile_name = "<script>&\"".into();
        let html = render_detail_page(
            &view,
            &context,
            "csrf",
            "activity",
            &ConsentState::NotSettled,
            None,
            &neutral(),
        );
        for fact in [
            "CABAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAFNSZ",
            "<dt>Simulated fee (stroops)</dt><dd>500100</dd>",
            "<dt>Inclusion fee (stroops)</dt><dd>100</dd>",
            "<dt>Resource fee (stroops)</dt><dd>500000</dd>",
            "&lt;script&gt;&amp;&quot;",
        ] {
            assert!(html.contains(fact), "missing {fact}");
        }
        assert!(!html.contains("Fee bound"), "no fabricated cap");
        assert!(!html.contains("Total fee cap"));
        assert!(!html.contains("Fee cap origin"));
        let bound = fixtures::sac_payment_intent(&entry, [0; 32], 1_000_000);
        let bound_view = PendingApprovalView::sac_payment(
            test_context().requirements(),
            &entry,
            &bound,
            None,
            entry.created_at_unix_ms,
        )
        .unwrap();
        let rendered = render_summary_html(&bound_view);
        assert!(rendered.contains("<dt>Total fee cap (stroops)</dt><dd>1000000</dd>"));
        assert!(rendered.contains("<dt>Fee cap origin</dt><dd>testnet_default</dd>"));
        let fixture =
            stellar_agent_core::approval::protected_fixtures::ProtectedConsentFixture::on_chain(
                "contract-render",
                Caip2::Testnet,
            );
        let body = fixture.policy_body(
            2,
            &[&stellar_agent_test_support::webauthn::fixture_authenticator()],
        );
        fixture.write_signed(&format!(
            "contract_transfer_max_fee_stroops = 700000\n{body}"
        ));
        let policy = fixture.current_policy();
        let signed = fixtures::sac_payment_intent(&entry, policy.digest(), 900_000);
        let signed_view = PendingApprovalView::sac_payment(
            fixture.profile().protection_requirements(),
            &entry,
            &signed,
            Some(&policy),
            entry.created_at_unix_ms,
        )
        .unwrap();
        let rendered = render_summary_html(&signed_view);
        assert!(rendered.contains("<dt>Total fee cap (stroops)</dt><dd>700000</dd>"));
        assert!(rendered.contains("<dt>Fee cap origin</dt><dd>signed_policy</dd>"));
        let intent = intent_of(
            serde_json::json!({"base": intent_base(&serde_json::json!("none")), "payload": {"contract_pay": {
                "destination": "CABAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAFNSZ", "asset": "native", "amount_stroops": "1", "explicit_inclusion_bid_stroops": "100"
            }}}),
        );
        let html = render_presence_consent_page(
            &view,
            &context,
            &serde_json::json!({"nonce": view.approval_nonce}),
            Some("ab12"),
            Some(&IntentView::new(&intent)),
            None,
            ConsentPageMode::OneShot,
            &neutral(),
        );
        assert!(html.contains("Contract payment"));
        assert!(html.contains("<dt>Inclusion bid (stroops)</dt><dd>100</dd>"));
        assert!(html.contains("<dt>Total fee cap (stroops)</dt><dd>300</dd>"));
        assert!(!html.contains("Fee cap per operation"));
        assert!(html.contains("CABAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAFNSZ"));
    }

    fn intent_of(value: serde_json::Value) -> stellar_agent_core::approval::ClassicIntent {
        serde_json::from_value(value).unwrap()
    }

    /// The intent base of the tests, with `memo`.
    fn intent_base(memo: &serde_json::Value) -> serde_json::Value {
        serde_json::json!({
            "chain_id": "stellar:mainnet",
            "source": "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY",
            "policy_digest": "11".repeat(32),
            "fee_bound_stroops": "300",
            "memo": memo,
        })
    }

    /// The labels of the fact rows of `html`, in their order.
    fn fact_labels(html: &str) -> Vec<&str> {
        html.split("<dt>")
            .skip(1)
            .map(|row| row.split_once("</dt>").unwrap().0)
            .collect()
    }

    /// The owner compares the asset and the memo with what they asked for, so
    /// both come first, and the nonce comes last.
    #[test]
    #[serial_test::serial]
    fn payment_facts_start_with_asset_and_memo_and_end_with_the_nonce() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let dir = TempDir::new().unwrap();
        let mut view = payment_view(&dir, false, NOW_MS);
        let html = render_summary_html(&view);
        let labels = fact_labels(&html);
        assert_eq!(labels[..3], ["Asset", "Memo", "Source"], "{html}");
        assert_eq!(labels.last(), Some(&"Approval ID"), "{html}");

        let ApprovalSummaryView::Payment {
            dest_asset,
            dest_amount_stroops,
            ..
        } = &mut view.summary
        else {
            panic!("a payment view");
        };
        *dest_asset = Some("USDC:G".to_owned());
        *dest_amount_stroops = Some(7);
        let html = render_summary_html(&view);
        let labels = fact_labels(&html);
        assert_eq!(labels[..3], ["Asset", "Memo", "Path payment"], "{html}");
        assert_eq!(labels[3], "Destination receives asset", "{html}");
        assert!(labels[4].starts_with("Destination receives"), "{html}");

        let intent = intent_of(serde_json::json!({
            "base": intent_base(&serde_json::json!("none")),
            "payload": {"pay": {
                "destination": "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL",
                "asset": "native", "amount_stroops": "1",
            }},
        }));
        let html = render_intent_html(
            "nonce",
            &stellar_agent_core::approval::IntentView::new(&intent),
            None,
        );
        let labels = fact_labels(&html);
        assert_eq!(
            labels[..6],
            [
                "Asset",
                "Memo",
                "Amount (stroops)",
                "Kind",
                "Network",
                "Source"
            ],
            "{html}"
        );
        assert_eq!(labels.last(), Some(&"Approval ID"), "{html}");
    }

    /// The view carries the resolved bound from either an explicit fee or caps.
    fn assert_classic_intent_fee_row(bound: &str) {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let dir = TempDir::new().unwrap();
        let view = payment_view(&dir, false, NOW_MS);
        let mut base = intent_base(&serde_json::json!("none"));
        base["fee_bound_stroops"] = serde_json::json!(bound);
        for payload in [
            serde_json::json!({"pay": {
                "destination": "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL",
                "asset": "native",
                "amount_stroops": "25000000",
            }}),
            serde_json::json!({"trustline": {
                "issuer": "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN",
                "code": "USDC",
                "limit_stroops": "100",
            }}),
        ] {
            let intent = intent_of(serde_json::json!({"base": base, "payload": payload}));
            let html = render_presence_consent_page(
                &view,
                &test_context(),
                &serde_json::json!({"nonce": view.approval_nonce}),
                Some("ab12"),
                Some(&IntentView::new(&intent)),
                None,
                ConsentPageMode::OneShot,
                &neutral(),
            );
            assert!(html.contains(&format!(
                "<dt>Fee cap per operation (stroops)</dt><dd>{bound}</dd>"
            )));
            assert!(!html.contains("Total fee cap"));
        }
    }

    #[test]
    #[serial_test::serial]
    fn classic_intent_page_labels_an_explicit_fee_per_operation() {
        assert_classic_intent_fee_row("175");
    }

    #[test]
    #[serial_test::serial]
    fn classic_intent_page_labels_a_fee_cap_per_operation() {
        assert_classic_intent_fee_row("300");
    }

    /// The mainnet consent page of a payment intent to M0 or M17 shows the
    /// full M destination and a `Base account` row; a G destination shows no
    /// base row.
    #[test]
    #[serial_test::serial]
    fn presence_consent_page_shows_the_muxed_base_account() {
        let guard_home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            guard_home
                .path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _guard_home = stellar_agent_test_support::StellarAgentHomeGuard::new(guard_home.path());
        use stellar_agent_core::approval::IntentView;
        let dir = TempDir::new().unwrap();
        let view = payment_view(&dir, false, NOW_MS);
        let context = test_context();
        let data = serde_json::json!({"nonce": view.approval_nonce});
        // G, M0 and M17 of the key `[0xD6; 32]`.
        let base = "GDLNNVWW23LNNVWW23LNNVWW23LNNVWW23LNNVWW23LNNVWW23LNMSZB";
        let base_row = format!("Base account</div>\n      <div class=\"addr\">{base}</div>");
        for (destination, muxed) in [
            (base, false),
            (
                "MDLNNVWW23LNNVWW23LNNVWW23LNNVWW23LNNVWW23LNNVWW23LNMAAAAAAAAAAAAC7WQ",
                true,
            ),
            (
                "MDLNNVWW23LNNVWW23LNNVWW23LNNVWW23LNNVWW23LNNVWW23LNMAAAAAAAAAAACGXWU",
                true,
            ),
        ] {
            assert_eq!(
                stellar_agent_core::payment_accounts::PaymentAccount::parse(destination)
                    .unwrap()
                    .muxed_id()
                    .is_some(),
                muxed
            );
            let intent = intent_of(serde_json::json!({
                "base": intent_base(&serde_json::json!("none")),
                "payload": {"pay": {
                    "destination": destination,
                    "asset": "native",
                    "amount_stroops": "25000000",
                }},
            }));
            let html = render_presence_consent_page(
                &view,
                &context,
                &data,
                Some("ab12"),
                Some(&IntentView::new(&intent)),
                None,
                ConsentPageMode::Inbox,
                &neutral(),
            );
            assert!(
                html.contains(&format!("<div class=\"addr\">{destination}</div>")),
                "{destination}"
            );
            assert_eq!(html.contains(&base_row), muxed, "{destination}");
            assert_eq!(html.contains("Base account"), muxed, "{destination}");
        }
    }

    /// With an intent, the consent page shows the intent's rows and fee
    /// bound in place of the envelope summary: no sequence and no simulated
    /// fee, the memo escaped, trustline removal and unlimited spelled out,
    /// and a claim's balance, asset, amount and claimant. The card around it
    /// stays.
    #[test]
    #[serial_test::serial]
    fn presence_consent_page_renders_the_intent() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::approval::IntentView;
        let dir = TempDir::new().unwrap();
        let view = payment_view(&dir, false, NOW_MS);
        let context = test_context();
        let data = serde_json::json!({"nonce": view.approval_nonce});
        let render = |intent: &stellar_agent_core::approval::ClassicIntent| {
            render_presence_consent_page(
                &view,
                &context,
                &data,
                Some("ab12"),
                Some(&IntentView::new(intent)),
                None,
                ConsentPageMode::Inbox,
                &neutral(),
            )
        };
        let pay = intent_of(serde_json::json!({
            "base": intent_base(&serde_json::json!({"text": "<b>&\"x"})),
            "payload": {"pay": {
                "destination": "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL",
                "asset": "native",
                "amount_stroops": "25000000",
            }},
        }));
        let html = render(&pay);
        for expected in [
            "<dt>Approval ID</dt>",
            "<dt>Kind</dt><dd>Payment</dd>",
            "<dt>Network</dt><dd>stellar:mainnet</dd>",
            "<dt>Source</dt><dd>GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY</dd>",
            "<div class=\"addr\">GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL</div>",
            "<dt>Asset</dt><dd>XLM</dd>",
            "<dt>Amount (stroops)</dt><dd>25000000</dd>",
            "<small>25000000 stroops</small>",
            "<dt>Memo</dt><dd>text &quot;&lt;b&gt;&amp;&quot;x&quot;</dd>",
            "<dt>Fee cap per operation (stroops)</dt><dd>300</dd>",
            "<dt>Policy digest</dt><dd>11111111...11111111</dd>",
            "<dt>Intent digest</dt><dd><code>ab12</code></dd>",
            r#"id="presence-approve""#,
            r#"id="presence-reject""#,
        ] {
            assert!(html.contains(expected), "{expected}");
        }
        assert!(html.contains(&kind_head_html(&view)));
        assert!(html.contains(&render_context_header_html(&context)));
        assert!(html.contains(&render_expiry_html(&view, true)));
        assert!(!html.contains(&render_summary_html(&view)));
        assert!(!html.contains("<b>&"));
        for absent in ["seq num", "Simulated fee", "Sequence"] {
            assert!(!html.contains(absent), "{absent}");
        }

        for (limit, expected, headline) in [
            (
                "0",
                "0 stroops (removes the trustline)",
                "Remove USDC trustline",
            ),
            (
                "100",
                "0.00001 USDC (100 stroops)",
                "Add or change USDC trustline",
            ),
            (
                "9223372036854775807",
                "unlimited",
                "Add or change USDC trustline",
            ),
        ] {
            let html = render(&intent_of(serde_json::json!({
                "base": intent_base(&serde_json::json!("none")),
                "payload": {"trustline": {
                    "issuer": "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN",
                    "code": "USDC",
                    "limit_stroops": limit,
                }},
            })));
            assert!(html.contains("<dt>Kind</dt><dd>Trustline</dd>"));
            assert!(html.contains(&format!(r#"<div class="d-amount">{headline}</div>"#)));
            assert!(html.contains(r#"<div class="addr-label">Issuer</div>"#));
            assert!(html.contains(r#"<div class="addr">GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN</div>"#));
            assert!(html.contains("<dt>Asset code</dt><dd>USDC</dd>"));
            assert!(
                html.contains(&format!("<dt>Limit</dt><dd>{expected}</dd>")),
                "{limit}"
            );
            assert!(html.contains("<dt>Memo</dt><dd>none</dd>"));
            assert!(!html.contains("seq num"));
        }

        let html = render(&intent_of(serde_json::json!({
            "base": intent_base(&serde_json::json!({"id": "7"})),
            "payload": {"claim": {
                "balance_id": format!("00000000{}", "0b".repeat(32)),
                "asset": {"issued": {
                    "code": "USDC",
                    "issuer": "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5",
                }},
                "amount_stroops": "1",
                "claimant": "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY",
            }},
        })));
        for expected in [
            "<dt>Kind</dt><dd>Claim</dd>",
            "<div class=\"addr\">BAAAWCYLBMFQWCYLBMFQWCYLBMFQWCYLBMFQWCYLBMFQWCYLBMFQWC4VWM</div>",
            "<dt>Asset (ledger entry)</dt><dd>USDC:GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5</dd>",
            "<dt>Amount (stroops, ledger entry)</dt><dd>1</dd>",
            "<dt>Claimant (selected source in ledger entry)</dt><dd>GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY</dd>",
            "<dt>Memo</dt><dd>id 7</dd>",
        ] {
            assert!(html.contains(expected), "{expected}");
        }
        assert!(!html.contains("seq num"));
    }

    #[test]
    #[serial_test::serial]
    fn claim_consent_page_labels_ledger_facts() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let dir = TempDir::new().unwrap();
        let view = payment_view(&dir, false, NOW_MS);
        let claimant = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";
        let issuer = "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5";
        for (asset, text) in [
            (serde_json::json!("native"), "XLM".to_owned()),
            (
                serde_json::json!({"issued": {"code": "USDC", "issuer": issuer}}),
                format!("USDC:{issuer}"),
            ),
        ] {
            let intent = intent_of(
                serde_json::json!({"base": intent_base(&serde_json::json!("none")), "payload": {"claim": {"balance_id": format!("00000000{}", "0b".repeat(32)), "asset": asset, "amount_stroops": "71", "claimant": claimant}}}),
            );
            for mode in [ConsentPageMode::Inbox, ConsentPageMode::OneShot] {
                let html = render_presence_consent_page(
                    &view,
                    &test_context(),
                    &serde_json::json!({"nonce": view.approval_nonce}),
                    Some("ab12"),
                    Some(&stellar_agent_core::approval::IntentView::new(&intent)),
                    None,
                    mode,
                    &neutral(),
                );
                for expected in [
                    "Balance id (ledger entry)".to_owned(),
                    "BAAAWCYLBMFQWCYLBMFQWCYLBMFQWCYLBMFQWCYLBMFQWCYLBMFQWC4VWM".to_owned(),
                    format!("<dt>Asset (ledger entry)</dt><dd>{text}</dd>"),
                    "<dt>Amount (stroops, ledger entry)</dt><dd>71</dd>".to_owned(),
                    format!(
                        "<dt>Claimant (selected source in ledger entry)</dt><dd>{claimant}</dd>"
                    ),
                    format!("<dt>Source</dt><dd>{claimant}</dd>"),
                ] {
                    assert!(html.contains(&expected), "{expected}");
                }
                assert!(!html.contains("second endpoint"));
            }
        }
    }

    #[test]
    fn inbox_page_has_data_island_and_app_js() {
        let dir = TempDir::new().unwrap();
        let html = render_inbox_page(
            &[payment_view(&dir, false, NOW_MS)],
            &[],
            false,
            0,
            false,
            "d",
            &neutral(),
        );
        assert!(html.contains(r#"id="pending-data""#));
        assert!(html.contains(r#"src="/static/app.js""#));
    }

    #[test]
    #[serial_test::serial]
    fn detail_page_escapes_summary_and_offers_approve() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let dir = TempDir::new().unwrap();
        let view = payment_view(&dir, false, NOW_MS);
        let html = render_detail_page(
            &view,
            &test_context(),
            &"c".repeat(64),
            &"d".repeat(64),
            &ConsentState::NotSettled,
            None,
            &neutral(),
        );
        assert!(html.contains("Approve"));
        assert!(html.contains("Reject"));
        // The raw `<script>` memo must be escaped, never literal.
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(html.contains(r#"id="approval-data""#));
    }

    #[test]
    #[serial_test::serial]
    fn detail_page_expired_hides_approve() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let dir = TempDir::new().unwrap();
        // Snapshot at the far future so the entry reports expired regardless of
        // the real creation clock stamped by `new_payment_pending`.
        let view = payment_view(&dir, false, u64::MAX);
        assert!(view.expired);
        let html = render_detail_page(
            &view,
            &test_context(),
            &"c".repeat(64),
            &"d".repeat(64),
            &ConsentState::NotSettled,
            None,
            &neutral(),
        );
        assert!(html.contains("expired"));
        assert!(!html.contains("id=\"approve-btn\""));
    }

    #[test]
    #[serial_test::serial]
    fn detail_page_attested_names_the_next_step() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let dir = TempDir::new().unwrap();
        let view = payment_view(&dir, true, NOW_MS);
        assert!(view.attested);
        let html = render_detail_page(
            &view,
            &test_context(),
            &"c".repeat(64),
            &"d".repeat(64),
            &ConsentState::Settled,
            None,
            &neutral(),
        );
        assert!(html.contains(APPROVED_MESSAGE), "{html}");
        assert!(!html.contains("Give this attestation to your agent"));
        assert!(!html.contains("id=\"approve-btn\""));
    }

    // ── render_summary_html: every ApprovalKind variant ─────────────────────

    fn claim_view(dir: &TempDir) -> PendingApprovalView {
        let mut store = PendingApprovalStore::open(dir.path().join("default.toml")).unwrap();
        let entry = fixtures::claim_pending(
            SOURCE_G,
            [0x0a; 32],
            Some(("XLM", 500)),
            100,
            1,
            process_uid_for_attestation().unwrap(),
            DEFAULT_TTL_MS,
        );
        store.insert(entry, NOW_MS).unwrap();
        store.snapshot(NOW_MS).into_iter().next().unwrap()
    }

    fn sign_with_passkey_view(dir: &TempDir) -> PendingApprovalView {
        let mut store = PendingApprovalStore::open(dir.path().join("default.toml")).unwrap();
        let entry = PendingApproval::new_passkey_pending(
            [0x01u8; 32],
            vec![0u8; 32],
            "CAAAA...BBBBB".to_owned(),
            vec![0],
            [0x02u8; 32],
            "localhost".to_owned(),
            process_uid_for_attestation().unwrap(),
            DEFAULT_TTL_MS,
        )
        .unwrap();
        store.insert(entry, NOW_MS).unwrap();
        store.snapshot(NOW_MS).into_iter().next().unwrap()
    }

    fn register_passkey_view(dir: &TempDir) -> PendingApprovalView {
        let mut store = PendingApprovalStore::open(dir.path().join("default.toml")).unwrap();
        let entry = PendingApproval::new_register_passkey_pending(
            "CAAAA...BBBBB".to_owned(),
            vec![0],
            [0x03u8; 32],
            "localhost".to_owned(),
            [0x04u8; 32],
            process_uid_for_attestation().unwrap(),
            DEFAULT_TTL_MS,
        )
        .unwrap();
        store.insert(entry, NOW_MS).unwrap();
        store.snapshot(NOW_MS).into_iter().next().unwrap()
    }

    fn toolset_first_invoke_gate_view(dir: &TempDir) -> PendingApprovalView {
        let mut store = PendingApprovalStore::open(dir.path().join("default.toml")).unwrap();
        let entry = PendingApproval::new_toolset_first_invoke_gate_pending(
            "my-toolset".to_owned(),
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            "1.0.0".to_owned(),
            "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd".to_owned(),
            "sign-payment".to_owned(),
            "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF".to_owned(),
            "XLM".to_owned(),
            0,
            1_000_000,
            process_uid_for_attestation().unwrap(),
            DEFAULT_TTL_MS,
        )
        .unwrap();
        store.insert(entry, NOW_MS).unwrap();
        store.snapshot(NOW_MS).into_iter().next().unwrap()
    }

    fn trustline_clawback_opt_in_view(dir: &TempDir) -> PendingApprovalView {
        let mut store = PendingApprovalStore::open(dir.path().join("default.toml")).unwrap();
        let entry = PendingApproval::new_trustline_clawback_opt_in_pending(
            "Test SDF Network ; September 2015".to_owned(),
            "USDC".to_owned(),
            "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5".to_owned(),
            process_uid_for_attestation().unwrap(),
            DEFAULT_TTL_MS,
        )
        .unwrap();
        store.insert(entry, NOW_MS).unwrap();
        store.snapshot(NOW_MS).into_iter().next().unwrap()
    }

    /// Builds a `RuleProposalSimulated` view with a `Default` context (the
    /// account-wide-authority callout case), one `Delegated` proposer
    /// signer, one `External` (WebAuthn-shaped) non-proposer signer, one
    /// recognized spending-limit policy, and both override flags set — this
    /// single fixture exercises every renderer branch at once.
    fn rule_proposal_view(dir: &TempDir) -> PendingApprovalView {
        rule_proposal_view_with_text(dir, "spend-daily", "Default rule \"spend-daily\"")
    }

    fn rule_proposal_view_with_text(
        dir: &TempDir,
        name: &str,
        summary_line: &str,
    ) -> PendingApprovalView {
        use base64::Engine as _;
        use stellar_agent_core::approval::{
            ContextRuleProposalSnapshot, RuleProposalContextType, RuleProposalPolicy,
            RuleProposalSigner,
        };
        use stellar_xdr::{Int128Parts, ScMap, ScMapEntry, ScSymbol, ScVal, WriteXdr};

        let entries: Vec<ScMapEntry> = vec![
            ScMapEntry {
                key: ScVal::Symbol(ScSymbol::try_from("period_ledgers").unwrap()),
                val: ScVal::U32(17_280),
            },
            ScMapEntry {
                key: ScVal::Symbol(ScSymbol::try_from("spending_limit").unwrap()),
                val: ScVal::I128(Int128Parts {
                    hi: 0,
                    lo: 10_000_000,
                }),
            },
        ];
        let scval = ScVal::Map(Some(ScMap(entries.try_into().unwrap())));
        let bytes = scval.to_xdr(stellar_xdr::Limits::none()).unwrap();
        let params_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);

        let definition = ContextRuleProposalSnapshot::new(
            RuleProposalContextType::Default,
            name.to_owned(),
            None,
            vec![
                RuleProposalSigner::delegated(
                    "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
                    true,
                ),
                RuleProposalSigner::external(
                    "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
                    vec![0xABu8; 65],
                    false,
                ),
            ],
            vec![RuleProposalPolicy::new(
                "CBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB".to_owned(),
                params_b64,
            )],
            vec![0],
            true,
            true,
        );

        let mut store = PendingApprovalStore::open(dir.path().join("default.toml")).unwrap();
        let entry = PendingApproval::new_rule_proposal_pending(
            "CDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD".to_owned(),
            "Test SDF Network ; September 2015".to_owned(),
            "stellar:testnet".to_owned(),
            definition,
            summary_line.to_owned(),
            process_uid_for_attestation().unwrap(),
            DEFAULT_TTL_MS,
        )
        .unwrap();
        store.insert(entry, NOW_MS).unwrap();
        store.snapshot(NOW_MS).into_iter().next().unwrap()
    }

    fn mpp_charge_view(dir: &TempDir) -> PendingApprovalView {
        let mut store = PendingApprovalStore::open(dir.path().join("default.toml")).unwrap();
        let now = stellar_agent_core::timefmt::now_unix_ms().unwrap();
        let recipient = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM";
        let entry = stellar_agent_core::approval::fixtures::bind_mpp_entry(
            PendingApproval::new_mpp_charge_pending(
                [0x11; 32],
                [0x22; 32],
                "default".to_owned(),
                "stellar:testnet".to_owned(),
                "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
                "http".to_owned(),
                "merchant.example".to_owned(),
                "/checkout".to_owned(),
                "1000000".to_owned(),
                recipient.to_owned(),
                recipient.to_owned(),
                now / 1_000 + 3_600,
                1_100,
                process_uid_for_attestation().unwrap(),
                DEFAULT_TTL_MS,
            )
            .unwrap(),
        );
        store.insert(entry, now).unwrap();
        store.snapshot(now).into_iter().next().unwrap()
    }

    fn rejected_view(dir: &TempDir) -> PendingApprovalView {
        let mut store = PendingApprovalStore::open(dir.path().join("default.toml")).unwrap();
        let entry = fixtures::payment_pending(
            SOURCE_G,
            DEST_G,
            "XLM",
            1_000,
            None,
            100,
            1,
            process_uid_for_attestation().unwrap(),
            DEFAULT_TTL_MS,
        );
        let nonce = entry.approval_nonce.clone();
        store.insert(entry, NOW_MS).unwrap();
        store.reject(&nonce, NOW_MS, DEFAULT_TTL_MS).unwrap();
        store.snapshot(NOW_MS).into_iter().next().unwrap()
    }

    /// A spent approval, the tombstone a commit leaves behind.
    fn consumed_view(dir: &TempDir) -> PendingApprovalView {
        let mut store = PendingApprovalStore::open(dir.path().join("default.toml")).unwrap();
        let entry = fixtures::payment_pending(
            SOURCE_G,
            DEST_G,
            "XLM",
            1_000,
            None,
            100,
            1,
            process_uid_for_attestation().unwrap(),
            DEFAULT_TTL_MS,
        );
        let nonce = entry.approval_nonce.clone();
        store.insert(entry, NOW_MS).unwrap();
        store
            .consume(
                &nonce,
                &"ab".repeat(32),
                stellar_agent_core::approval::ConsumedOutcome::Unknown,
            )
            .unwrap();
        store.snapshot(NOW_MS).into_iter().next().unwrap()
    }

    /// A spent approval says so and offers no decision.
    ///
    /// The entry is settled: the commit spent it and the chain owns the
    /// outcome. A Reject button there would present an action that changes
    /// nothing, and the page would say nothing about why.
    #[test]
    #[serial_test::serial]
    fn a_spent_approval_shows_its_state_and_offers_no_action() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let dir = TempDir::new().unwrap();
        let view = consumed_view(&dir);
        let html = render_detail_page(
            &view,
            &test_context(),
            "aa",
            "bb",
            &ConsentState::NotSettled,
            None,
            &PageIdentity::default(),
        );

        assert!(
            html.contains("already spent on a submission"),
            "the page states the entry was spent: {html}"
        );
        assert!(
            !html.contains("reject-btn"),
            "a spent approval offers no reject button: {html}"
        );
        assert!(
            !html.contains("approve-btn"),
            "a spent approval offers no approve button: {html}"
        );
        assert_eq!(kind_pill(&view).0, "SPENT (UNKNOWN)");
        for row in [
            "<dt>Spent kind</dt><dd>payment</dd>",
            "<dt>Outcome</dt><dd>unknown</dd>",
            "<dt>Reference</dt><dd>abababab...abababab</dd>",
        ] {
            assert!(html.contains(row), "missing {row}: {html}");
        }
        assert!(!html.contains("unrecognised kind"), "{html}");
    }

    #[test]
    fn render_summary_html_covers_claim() {
        let dir = TempDir::new().unwrap();
        let html = render_summary_html(&claim_view(&dir));
        assert!(html.contains("Balance id"));
        assert!(html.contains("Source"));
    }

    #[test]
    fn render_summary_html_covers_sign_with_passkey() {
        let dir = TempDir::new().unwrap();
        let html = render_summary_html(&sign_with_passkey_view(&dir));
        assert!(html.contains("Smart account"));
        assert!(html.contains("RP id"));
    }

    #[test]
    fn render_summary_html_covers_register_passkey() {
        let dir = TempDir::new().unwrap();
        let html = render_summary_html(&register_passkey_view(&dir));
        assert!(html.contains("Smart account"));
        assert!(html.contains("Rule ids"));
    }

    #[test]
    fn render_summary_html_covers_toolset_first_invoke_gate() {
        let dir = TempDir::new().unwrap();
        let html = render_summary_html(&toolset_first_invoke_gate_view(&dir));
        assert!(html.contains("Toolset"));
        assert!(html.contains("Capability"));
        assert!(html.contains("Amount min"));
        assert!(html.contains("Amount max"));
    }

    #[test]
    fn render_summary_html_covers_trustline_clawback_opt_in() {
        let dir = TempDir::new().unwrap();
        let mut view = trustline_clawback_opt_in_view(&dir);
        let html = render_summary_html(&view);
        assert!(html.contains("Network"));
        assert!(
            html.contains(
                "<div class=\"addr-label\">Issuer</div>\n      <div class=\"addr\">\
                 GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5</div>"
            ),
            "{html}"
        );
        // Markup and a right-to-left override in the issuer show as text.
        let ApprovalSummaryView::TrustlineClawbackOptIn { asset_issuer, .. } = &mut view.summary
        else {
            panic!("clawback opt-in summary: {:?}", view.summary)
        };
        *asset_issuer = "<b>\u{202e}GBBD".to_owned();
        let html = render_summary_html(&view);
        assert!(
            html.contains("<div class=\"addr\">&lt;b&gt;\\u{202e}GBBD</div>"),
            "{html}"
        );
    }

    #[test]
    fn render_summary_html_covers_rejected() {
        let dir = TempDir::new().unwrap();
        let html = render_summary_html(&rejected_view(&dir));
        assert!(
            html.contains("<dt>Rejected kind</dt><dd>payment</dd>"),
            "{html}"
        );
    }

    #[test]
    fn render_summary_html_covers_rule_proposal() {
        let dir = TempDir::new().unwrap();
        let html = render_summary_html(&rule_proposal_view(&dir));
        assert!(html.contains("Smart account"));
        assert!(html.contains("Proposal digest"));
    }

    #[test]
    fn kind_is_approvable_true_for_rule_proposal() {
        let dir = TempDir::new().unwrap();
        assert!(kind_is_approvable(&rule_proposal_view(&dir).summary));
    }

    #[test]
    fn render_rule_proposal_definition_html_shows_account_wide_authority_callout() {
        let dir = TempDir::new().unwrap();
        let view = rule_proposal_view(&dir);
        let ApprovalSummaryView::RuleProposal { definition, .. } = &view.summary else {
            panic!("expected RuleProposal summary");
        };
        let html = render_rule_proposal_definition_html(definition);
        assert!(
            html.contains("ACCOUNT-WIDE AUTHORITY"),
            "Default context must render the callout: {html}"
        );
    }

    #[test]
    fn render_rule_proposal_definition_html_tags_proposer_and_shows_full_pubkey() {
        let dir = TempDir::new().unwrap();
        let view = rule_proposal_view(&dir);
        let ApprovalSummaryView::RuleProposal { definition, .. } = &view.summary else {
            panic!("expected RuleProposal summary");
        };
        let html = render_rule_proposal_definition_html(definition);
        assert!(
            html.contains("<strong>PROPOSER</strong>"),
            "the delegated proposer signer must be tagged: {html}"
        );
        // WYSIWYS: the fixture's external signer pubkey is 65 bytes of
        // 0xAB — the FULL hex encoding (130 chars), not a truncated prefix,
        // must appear so the rendered value is verifiable against the
        // digest bound into proposal_sha256.
        let full_pubkey_hex = "ab".repeat(65);
        assert!(
            html.contains(&full_pubkey_hex),
            "external signer's FULL pubkey must render as hex, not a prefix: {html}"
        );
    }

    #[test]
    fn render_rule_proposal_definition_html_renders_typed_spending_limit() {
        let dir = TempDir::new().unwrap();
        let view = rule_proposal_view(&dir);
        let ApprovalSummaryView::RuleProposal { definition, .. } = &view.summary else {
            panic!("expected RuleProposal summary");
        };
        let html = render_rule_proposal_definition_html(definition);
        assert!(html.contains("spending-limit:"));
        assert!(html.contains("10000000 stroops"));
        assert!(html.contains("17280 ledgers"));
    }

    #[test]
    fn render_rule_proposal_definition_html_falls_back_to_raw_for_unrecognized_policy_params() {
        use base64::Engine as _;
        use stellar_agent_core::approval::{
            ContextRuleProposalSnapshot, RuleProposalContextType, RuleProposalPolicy,
            RuleProposalSigner,
        };
        let raw_params =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b"not a spending limit");
        let definition = ContextRuleProposalSnapshot::new(
            RuleProposalContextType::CallContract {
                contract: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
            },
            "spend-daily".to_owned(),
            None,
            vec![RuleProposalSigner::delegated(
                "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
                true,
            )],
            vec![RuleProposalPolicy::new(
                "CBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB".to_owned(),
                raw_params.clone(),
            )],
            vec![0],
            false,
            false,
        );
        let html = render_rule_proposal_definition_html(&definition);
        assert!(!html.contains("spending-limit:"));
        // WYSIWYS: the fallback must show the ACTUAL params content, not
        // merely a byte count — a count is not verifiable against what
        // gets bound into proposal_sha256.
        assert!(
            html.contains(&raw_params),
            "raw fallback must render the actual base64 XDR string, not just a byte count: {html}"
        );
    }

    #[test]
    fn render_rule_proposal_definition_html_same_policy_address_different_params_render_differently()
     {
        use base64::Engine as _;
        use stellar_agent_core::approval::{
            ContextRuleProposalSnapshot, RuleProposalContextType, RuleProposalPolicy,
            RuleProposalSigner,
        };
        let params_a =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b"unrecognized params A");
        let params_b =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b"unrecognized params B");
        let build = |params: String| {
            ContextRuleProposalSnapshot::new(
                RuleProposalContextType::CallContract {
                    contract: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
                },
                "spend-daily".to_owned(),
                None,
                vec![RuleProposalSigner::delegated(
                    "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
                    true,
                )],
                // Same policy_address in both — only params_xdr_b64 differs.
                vec![RuleProposalPolicy::new(
                    "CBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB".to_owned(),
                    params,
                )],
                vec![0],
                false,
                false,
            )
        };
        let html_a = render_rule_proposal_definition_html(&build(params_a));
        let html_b = render_rule_proposal_definition_html(&build(params_b));
        assert_ne!(
            html_a, html_b,
            "two proposals sharing a policy_address but with different params_xdr_b64 must \
             render differently, proving CONTENT (not just address) is displayed"
        );
    }

    #[test]
    fn render_rule_proposal_definition_html_shows_both_override_warnings() {
        let dir = TempDir::new().unwrap();
        let view = rule_proposal_view(&dir);
        let ApprovalSummaryView::RuleProposal { definition, .. } = &view.summary else {
            panic!("expected RuleProposal summary");
        };
        let html = render_rule_proposal_definition_html(definition);
        assert!(html.contains("accept_mutable_verifier is"));
        assert!(html.contains("accept_unknown_verifier is"));
    }

    #[test]
    fn render_rule_proposal_definition_html_escapes_malicious_rule_name() {
        use stellar_agent_core::approval::{
            ContextRuleProposalSnapshot, RuleProposalContextType, RuleProposalSigner,
        };
        let definition = ContextRuleProposalSnapshot::new(
            RuleProposalContextType::CallContract {
                contract: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
            },
            "</script><script>alert(1)</script>".to_owned(),
            None,
            vec![RuleProposalSigner::delegated(
                "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
                false,
            )],
            vec![],
            vec![0],
            false,
            false,
        );
        let html = render_rule_proposal_definition_html(&definition);
        assert!(
            !html.contains("<script>alert(1)</script>"),
            "rule name must be HTML-escaped, not passed through raw: {html}"
        );
        assert!(html.contains("&lt;script&gt;"));
    }

    /// The detail page's "informational kind" actions branch (no interactive
    /// approve, reject only) fires for a kind that is not approvable
    /// (`kind_is_approvable` excludes passkey kinds), not expired, and not yet
    /// attested — distinct from the expired branch, which renders identical
    /// markup but is reached via a different condition.
    #[test]
    #[serial_test::serial]
    fn detail_page_informational_kind_offers_reject_only() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let dir = TempDir::new().unwrap();
        let view = sign_with_passkey_view(&dir);
        assert!(!view.expired);
        assert!(!view.attested);
        assert!(!kind_is_approvable(&view.summary));
        let html = render_detail_page(
            &view,
            &test_context(),
            &"c".repeat(64),
            &"d".repeat(64),
            &ConsentState::NotSettled,
            None,
            &neutral(),
        );
        assert!(html.contains(r#"id="reject-btn""#));
        assert!(!html.contains(r#"id="approve-btn""#));
    }

    /// A `Rejected` tombstone view offers neither Approve nor Reject.
    #[test]
    #[serial_test::serial]
    fn detail_page_rejected_tombstone_offers_no_actions() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let dir = TempDir::new().unwrap();
        let view = rejected_view(&dir);
        assert!(matches!(view.summary, ApprovalSummaryView::Rejected { .. }));
        let html = render_detail_page(
            &view,
            &test_context(),
            &"c".repeat(64),
            &"d".repeat(64),
            &ConsentState::NotSettled,
            None,
            &neutral(),
        );
        assert!(!html.contains(r#"id="approve-btn""#));
        assert!(!html.contains(r#"id="reject-btn""#));
    }

    #[test]
    fn render_not_found_page_states_the_check_and_links_inbox() {
        let html = render_not_found_page(&neutral(), TRUST_LINE_LOOPBACK);
        assert!(html.contains(
            "Approval ID must identify a pending approval; return to the inbox and\n         \
             select an available request."
        ));
        assert!(html.contains(r#"href="/inbox""#));
        assert!(html.contains("Approval not found"));
        assert!(html.contains(TRUST_LINE_LOOPBACK));
    }

    #[test]
    fn render_blocked_page_only_says_so_and_links_the_inbox() {
        let html = render_blocked_page(&neutral(), TRUST_LINE_LOOPBACK);
        for shown in [
            "<h1>Request blocked</h1>",
            "<p class=\"lead\">Blocked. This request can no longer be approved.</p>",
            "href=\"/inbox\"",
            TRUST_LINE_LOOPBACK,
        ] {
            assert!(html.contains(shown), "{shown}: {html}");
        }
        for absent in ["<script", "<button"] {
            assert!(!html.contains(absent), "{absent}: {html}");
        }
    }

    // ── Design surface and per-deployment identity ───────────────────────

    fn every_page(dir: &TempDir, identity: &PageIdentity) -> Vec<(&'static str, String)> {
        let view = payment_view(dir, false, NOW_MS);
        vec![
            (
                "inbox",
                render_inbox_page(
                    std::slice::from_ref(&view),
                    &[],
                    false,
                    0,
                    false,
                    "d",
                    identity,
                ),
            ),
            (
                "empty inbox",
                render_inbox_page(&[], &[], false, 0, false, "d", identity),
            ),
            (
                "detail",
                render_detail_page(
                    &view,
                    &test_context(),
                    &"c".repeat(64),
                    &"d".repeat(64),
                    &ConsentState::NotSettled,
                    None,
                    identity,
                ),
            ),
            (
                "not found",
                render_not_found_page(identity, TRUST_LINE_LOOPBACK),
            ),
            (
                "blocked",
                render_blocked_page(identity, TRUST_LINE_LOOPBACK),
            ),
            ("busy", render_busy_page(identity, TRUST_LINE_LOOPBACK)),
        ]
    }

    /// A duplicated stylesheet would silently double every rule; a missing one
    /// would render the page unstyled. The design is the same on every
    /// deployment, so it holds under each identity.
    #[test]
    #[serial_test::serial]
    fn every_page_embeds_the_brand_style_exactly_once() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let dir = TempDir::new().unwrap();
        for identity in [neutral(), named(), marked()] {
            for (_, html) in every_page(&dir, &identity) {
                assert_eq!(
                    html.matches(BRAND_STYLE).count(),
                    1,
                    "the brand style must appear exactly once per page"
                );
            }
        }
    }

    /// Toolset gate metadata wraps within the content column so the full install identity remains visible.
    /// Its selector outranks the base metadata rule regardless of stylesheet order.
    #[test]
    fn the_toolset_gate_meta_line_wraps_instead_of_clipping() {
        let selector = ".ap-meta.toolset-gate {";
        assert_eq!(
            INBOX_STYLE.matches(selector).count(),
            1,
            "the inbox style must hold exactly one toolset gate meta rule"
        );
        let start = INBOX_STYLE.find(selector).unwrap() + selector.len();
        let body = &INBOX_STYLE[start..];
        let body = &body[..body.find('}').unwrap()];
        let mut declarations: Vec<&str> = body
            .split(';')
            .map(str::trim)
            .filter(|declaration| !declaration.is_empty())
            .collect();
        declarations.sort_unstable();
        assert_eq!(
            declarations,
            [
                "overflow-wrap: anywhere",
                "overflow: visible",
                "text-overflow: clip",
                "white-space: normal",
            ],
            "the toolset gate meta rule must lift the clipping and wrap long tokens"
        );
    }

    /// An unconfigured deployment serves no project identity. This wallet is
    /// self-hosted by third parties: a default identity would put the
    /// project's mark and name inside somebody else's deployment.
    #[test]
    #[serial_test::serial]
    fn an_unconfigured_deployment_serves_no_mark_and_no_wordmark() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let dir = TempDir::new().unwrap();
        for (_, html) in every_page(&dir, &neutral()) {
            assert!(
                !html.contains(MARK_PATH_DATA),
                "the project mark must be absent from an unconfigured page: {html}"
            );
            assert!(
                !html.contains(">STELLAR<"),
                "the STELLAR overline must be absent from an unconfigured page: {html}"
            );
            assert!(
                !html.contains("Agent Wallet"),
                "the project wordmark must be absent from an unconfigured page: {html}"
            );
        }
    }

    /// A configured display name renders, and reaches only the identity block.
    #[test]
    #[serial_test::serial]
    fn a_configured_display_name_renders_on_every_page() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let dir = TempDir::new().unwrap();
        for (_, html) in every_page(&dir, &named()) {
            assert!(
                html.contains("Acme Ops"),
                "the configured display name must render: {html}"
            );
            assert!(
                !html.contains(MARK_PATH_DATA),
                "a name alone must not turn the mark on: {html}"
            );
        }
    }

    /// A name carrying markup renders as inert text on every page.
    #[test]
    #[serial_test::serial]
    fn an_injection_payload_in_the_display_name_renders_inert() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let dir = TempDir::new().unwrap();
        let hostile = PageIdentity::new(Some(r#"</title><script>alert(1)</script>"#), false);
        for (_, html) in every_page(&dir, &hostile) {
            assert!(
                !html.contains("<script>alert(1)</script>"),
                "the payload must not reach the page as markup: {html}"
            );
            assert!(
                html.contains("&lt;/title&gt;&lt;script&gt;alert(1)&lt;/script&gt;"),
                "the payload must render as escaped text: {html}"
            );
        }
    }

    /// The mark renders when the deployment asks for it.
    #[test]
    #[serial_test::serial]
    fn the_project_mark_renders_when_enabled() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let dir = TempDir::new().unwrap();
        for (_, html) in every_page(&dir, &marked()) {
            assert!(
                html.contains(MARK_PATH_DATA),
                "the project mark must render when enabled: {html}"
            );
        }
    }

    /// The consent surface is not themeable. The decision card, including its
    /// approval deadline, renders identically under every identity.
    /// Configuration cannot change what the page says is being signed.
    #[test]
    #[serial_test::serial]
    fn the_transaction_detail_block_is_identical_under_every_identity() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let dir = TempDir::new().unwrap();
        let view = payment_view(&dir, false, NOW_MS);
        let csrf = "c".repeat(64);

        let blocks: Vec<String> = [neutral(), named(), marked()]
            .iter()
            .map(|identity| {
                decision_block(&render_detail_page(
                    &view,
                    &test_context(),
                    &csrf,
                    &"d".repeat(64),
                    &ConsentState::NotSettled,
                    None,
                    identity,
                ))
                .to_owned()
            })
            .collect();

        assert!(
            blocks[0].contains("0.2500000 XLM") && blocks[0].contains("btn reject"),
            "the extracted block must be the decision card: {}",
            blocks[0]
        );
        assert_eq!(
            blocks[0], blocks[1],
            "a configured display name must not change the decision card"
        );
        assert_eq!(
            blocks[0], blocks[2],
            "enabling the project mark must not change the decision card"
        );
    }

    /// The `<div class="decision">` region of a detail page: everything the
    /// operator consents to.
    fn decision_block(html: &str) -> &str {
        let open = r#"<div class="decision">"#;
        let start = html
            .find(open)
            .expect("detail page must carry a decision card");
        let end = html
            .find("</main>")
            .expect("detail page must close its main");
        &html[start..end]
    }

    /// `img-src 'self'` blocks every remote origin, so a page referencing one
    /// would render a hole rather than fail loudly.
    #[test]
    #[serial_test::serial]
    fn every_page_references_no_external_origin() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let dir = TempDir::new().unwrap();
        for identity in [neutral(), named(), marked()] {
            for (label, html) in every_page(&dir, &identity) {
                // The endpoint authority is inert text in one exact header row.
                let endpoint_row = format!(
                    "<dt>Endpoint</dt><dd>{}</dd>",
                    html_escape(&test_context().endpoint_host)
                );
                assert_eq!(
                    html.matches(&endpoint_row).count(),
                    usize::from(label == "detail"),
                    "only the detail page has exactly one endpoint row (page {label})"
                );
                let html = html.replacen(&endpoint_row, "", 1);
                assert!(!html.contains("http://"));
                assert!(!html.contains("https://"));
            }
        }
    }

    // ── Detail page: what the operator consents to ───────────────────────

    /// The amount appears in both denominations and the destination in full:
    /// the human form is what gets read, the stroop count is what matches the
    /// CLI and the audit record, and a truncated address cannot be verified.
    #[test]
    #[serial_test::serial]
    fn detail_page_renders_payment_amount_in_both_denominations_and_the_full_destination() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let dir = TempDir::new().unwrap();
        let view = payment_view(&dir, false, NOW_MS);
        let html = render_detail_page(
            &view,
            &test_context(),
            &"c".repeat(64),
            &"d".repeat(64),
            &ConsentState::NotSettled,
            None,
            &neutral(),
        );

        // The fixture is 2_500_000 stroops of XLM.
        assert!(
            html.contains("0.2500000 XLM"),
            "the human denomination must be rendered: {html}"
        );
        assert!(
            html.contains("2500000 stroops"),
            "the stroop count must be rendered alongside it: {html}"
        );
        let destination = DEST_G;
        assert!(
            html.contains(&format!(r#"<div class="addr">{destination}</div>"#)),
            "the destination must render whole, in the address block: {html}"
        );
    }

    /// The conversion is `StellarAmount`'s, so the seven-decimal quantization
    /// holds at a magnitude a float would already have rounded.
    #[test]
    #[serial_test::serial]
    fn detail_page_payment_amount_survives_the_f64_precision_boundary() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let dir = TempDir::new().unwrap();
        let mut store = PendingApprovalStore::open(dir.path().join("default.toml")).unwrap();
        let entry = fixtures::payment_pending(
            SOURCE_G,
            DEST_G,
            "XLM",
            9_007_199_254_740_993, // 2^53 + 1
            None,
            100,
            7,
            process_uid_for_attestation().unwrap(),
            DEFAULT_TTL_MS,
        );
        store.insert(entry, NOW_MS).unwrap();
        let view = store.snapshot(NOW_MS).into_iter().next().unwrap();

        let html = render_detail_page(
            &view,
            &test_context(),
            &"c".repeat(64),
            &"d".repeat(64),
            &ConsentState::NotSettled,
            None,
            &neutral(),
        );
        assert!(html.contains("900719925.4740993 XLM"), "{html}");
        assert!(html.contains("9007199254740993 stroops"), "{html}");
    }

    /// A non-XLM classic asset keeps the protocol's seven-decimal scale and
    /// carries its own code; the issuer stays on the untouched `Asset` field.
    #[test]
    #[serial_test::serial]
    fn detail_page_renders_a_non_xlm_asset_with_its_own_code() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let dir = TempDir::new().unwrap();
        let mut store = PendingApprovalStore::open(dir.path().join("default.toml")).unwrap();
        let issuer = "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5";
        let entry = fixtures::payment_pending(
            SOURCE_G,
            DEST_G,
            &format!("USDC:{issuer}"),
            12_500_000,
            None,
            100,
            7,
            process_uid_for_attestation().unwrap(),
            DEFAULT_TTL_MS,
        );
        store.insert(entry, NOW_MS).unwrap();
        let view = store.snapshot(NOW_MS).into_iter().next().unwrap();

        let html = render_detail_page(
            &view,
            &test_context(),
            &"c".repeat(64),
            &"d".repeat(64),
            &ConsentState::NotSettled,
            None,
            &neutral(),
        );
        assert!(html.contains("1.2500000 USDC"), "{html}");
        assert!(
            html.contains(&format!("USDC:{issuer}")),
            "the full asset identifier, issuer included, must still render: {html}"
        );
    }

    /// The button names what is being approved, so a mis-navigated tab cannot
    /// be confirmed on muscle memory alone.
    #[test]
    #[serial_test::serial]
    fn detail_page_approve_button_names_the_kind() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let dir = TempDir::new().unwrap();
        let html = render_detail_page(
            &payment_view(&dir, false, NOW_MS),
            &test_context(),
            &"c".repeat(64),
            &"d".repeat(64),
            &ConsentState::NotSettled,
            None,
            &neutral(),
        );
        assert!(html.contains(">Approve payment</button>"), "{html}");
        assert!(html.contains(r#"class="btn reject""#), "{html}");
        assert!(
            html.contains("Nothing is signed until you decide."),
            "{html}"
        );
    }

    /// Each stored kind has its own pill text, except that the two passkey kinds
    /// share one. Of the stored kinds, only these two are amber.
    #[test]
    #[serial_test::serial]
    fn detail_page_kind_pill_covers_every_kind() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        // A store file holds one entry per fixture, so each fixture gets its
        // own directory rather than reading back the first entry written.
        type Fixture = fn(&TempDir) -> PendingApprovalView;
        let fixtures: [(Fixture, &str, bool); 11] = [
            (
                |_| {
                    view_of(fixtures::x402_pending_on_chain(
                        stellar_agent_core::profile::caip2::Caip2::Testnet,
                        fixtures::sc_contract(4),
                        fixtures::sc_contract(5),
                        DEFAULT_TTL_MS,
                    ))
                },
                "X402 PAYMENT",
                false,
            ),
            (trustline_view, "TRUSTLINE", false),
            (claim_view, "CLAIM", false),
            (mpp_charge_view, "CHARGE", false),
            (sign_with_passkey_view, "PASSKEY", true),
            (register_passkey_view, "PASSKEY", true),
            (toolset_first_invoke_gate_view, "TOOLSET GATE", false),
            (trustline_clawback_opt_in_view, "CLAWBACK OPT-IN", false),
            (rule_proposal_view, "RULE PROPOSAL", false),
            (rejected_view, "REJECTED", false),
            (consumed_view, "SPENT (UNKNOWN)", false),
        ];
        for (build, expected, warn) in fixtures {
            let dir = TempDir::new().unwrap();
            let view = build(&dir);
            assert_context_header(&view);
            let (label, is_warn) = kind_pill(&view);
            assert_eq!(label, expected, "kind pill for {}", view.kind_name);
            assert_eq!(is_warn, warn, "warn variant for {}", view.kind_name);
        }

        let dir = TempDir::new().unwrap();
        let payment = payment_view(&dir, false, NOW_MS);
        assert_context_header(&payment);
        assert_eq!(kind_pill(&payment), ("PAYMENT".to_owned(), false));
    }

    /// Pending detail pages show the approval deadline.
    /// Unavailable requests keep their absolute timestamps.
    #[test]
    #[serial_test::serial]
    fn detail_page_expiry_sentence_is_selected_by_state() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let dir = TempDir::new().unwrap();
        let live = render_detail_page(
            &payment_view(&dir, false, NOW_MS),
            &test_context(),
            &"c".repeat(64),
            &"d".repeat(64),
            &ConsentState::NotSettled,
            None,
            &neutral(),
        );
        assert!(live.contains(r#"data-expiry-form="remaining""#), "{live}");
        assert!(live.contains(". Approve by"), "{live}");
        assert!(
            !live.contains("After approval, the action must run within"),
            "{live}"
        );

        let dir = TempDir::new().unwrap();
        let expired = render_detail_page(
            &payment_view(&dir, false, u64::MAX),
            &test_context(),
            &"c".repeat(64),
            &"d".repeat(64),
            &ConsentState::NotSettled,
            None,
            &neutral(),
        );
        assert!(
            expired.contains(r#"data-expiry-form="absolute""#),
            "{expired}"
        );
        assert!(
            !expired.contains("After approval, the action must run within"),
            "an expired request has no execution window: {expired}"
        );

        let dir = TempDir::new().unwrap();
        let attested = render_detail_page(
            &payment_view(&dir, true, NOW_MS),
            &test_context(),
            &"c".repeat(64),
            &"d".repeat(64),
            &ConsentState::Settled,
            None,
            &neutral(),
        );
        assert!(
            attested.contains(r#"data-expiry-form="absolute""#),
            "{attested}"
        );
        assert!(
            !attested.contains("After approval, the action must run within"),
            "a resolved request offers no actions, so it cannot promise one: {attested}"
        );

        let dir = TempDir::new().unwrap();
        let rejected = render_detail_page(
            &rejected_view(&dir),
            &test_context(),
            &"c".repeat(64),
            &"d".repeat(64),
            &ConsentState::NotSettled,
            None,
            &neutral(),
        );
        assert!(
            rejected.contains(r#"data-expiry-form="absolute""#),
            "{rejected}"
        );
        assert!(
            !rejected.contains("After approval, the action must run within"),
            "a rejected request cannot be rejected again: {rejected}"
        );
    }

    fn consent_expiry_page(view: &PendingApprovalView, renders_intent: bool) -> String {
        let intent = intent_of(serde_json::json!({
            "base": intent_base(&serde_json::json!("none")),
            "payload": {"pay": {
                "destination": "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL",
                "asset": "native", "amount_stroops": "25000000",
            }},
        }));
        render_presence_consent_page(
            view,
            &test_context(),
            &serde_json::json!({"nonce": view.approval_nonce}),
            None,
            renders_intent.then(|| IntentView::new(&intent)).as_ref(),
            None,
            ConsentPageMode::OneShot,
            &neutral(),
        )
    }

    fn assert_execution_window(lifetime_ms: u64, window: &str) {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let dir = TempDir::new().unwrap();
        let mut view = payment_view(&dir, false, NOW_MS);
        view.created_at_unix_ms = NOW_MS;
        view.expires_at_unix_ms = NOW_MS + lifetime_ms;
        let html = consent_expiry_page(&view, true);
        assert!(html.contains(&format!(
            r#"data-created-ms="{NOW_MS}" data-expires-ms="{}""#,
            NOW_MS + lifetime_ms
        )));
        assert!(html.contains(". Approve by"));
        assert!(!html.contains("data-execution-minutes"));
        assert!(
            html.contains(&format!(
                r#"id="execution-minutes">After approval, the action must run within {window}."#
            )),
            "{html}"
        );
    }

    #[test]
    #[serial_test::serial]
    fn day_entry_has_fifteen_minute_execution_window() {
        assert_execution_window(86_400_000, "15 minutes");
    }

    #[test]
    #[serial_test::serial]
    fn short_entry_has_ten_minute_execution_window() {
        assert_execution_window(600_000, "10 minutes");
    }

    #[test]
    #[serial_test::serial]
    fn execution_window_preserves_partial_minutes() {
        assert_execution_window(100_000, "1 minute 40 seconds");
    }

    #[test]
    #[serial_test::serial]
    fn execution_window_formats_seconds_and_singular_units() {
        for (lifetime, window) in [
            (45_000, "45 seconds"),
            (60_000, "1 minute"),
            (1_000, "1 second"),
            (61_000, "1 minute 1 second"),
            (121_999, "2 minutes 1 second"),
        ] {
            assert_execution_window(lifetime, window);
        }
    }

    #[test]
    #[serial_test::serial]
    fn consent_without_intent_has_no_execution_window() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let dir = TempDir::new().unwrap();
        let html = consent_expiry_page(&payment_view(&dir, false, NOW_MS), false);
        assert!(html.contains(". Approve by"));
        assert!(!html.contains("After approval, the action must run within"));
    }

    #[test]
    #[serial_test::serial]
    fn unavailable_intent_has_no_execution_window() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let dir = TempDir::new().unwrap();
        let mut view = payment_view(&dir, false, NOW_MS);
        view.expired = true;
        assert!(
            !consent_expiry_page(&view, true)
                .contains("After approval, the action must run within")
        );
    }

    #[test]
    #[serial_test::serial]
    fn execution_window_saturates_reversed_timestamps() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let dir = TempDir::new().unwrap();
        let mut view = payment_view(&dir, false, NOW_MS);
        view.created_at_unix_ms = view.expires_at_unix_ms + 1;
        assert!(
            consent_expiry_page(&view, true)
                .contains("After approval, the action must run within 0 seconds.")
        );
    }

    #[test]
    #[serial_test::serial]
    fn trustline_headline_escapes_asset_code() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let dir = TempDir::new().unwrap();
        let mut view = trustline_view(&dir);
        let ApprovalSummaryView::Trustline { asset_code, .. } = &mut view.summary else {
            panic!("trustline fixture");
        };
        *asset_code = "<USD>\u{202e}".into();
        for html in [
            render_detail_page(
                &view,
                &test_context(),
                "csrf",
                "activity",
                &ConsentState::NotSettled,
                None,
                &neutral(),
            ),
            render_presence_consent_page(
                &view,
                &test_context(),
                &serde_json::json!({}),
                None,
                None,
                None,
                ConsentPageMode::OneShot,
                &neutral(),
            ),
        ] {
            assert!(html.contains(
                "<div class=\"d-amount\">Add or change &lt;USD&gt;\\u{202e} trustline</div>"
            ));
            assert!(!html.contains("<USD>"));
        }
    }

    /// The nonce is what the operator matches against the CLI and the audit
    /// record, so it is rendered as a visible field, not only in the island.
    #[test]
    #[serial_test::serial]
    fn detail_page_renders_the_nonce_as_a_visible_field() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let dir = TempDir::new().unwrap();
        let view = payment_view(&dir, false, NOW_MS);
        let html = render_detail_page(
            &view,
            &test_context(),
            &"c".repeat(64),
            &"d".repeat(64),
            &ConsentState::NotSettled,
            None,
            &neutral(),
        );
        assert!(!html.contains("<dt>Reference from the agent</dt>"));
        assert!(
            html.contains(&format!(
                "<dt>Approval ID</dt><dd>{}</dd>",
                html_escape(&view.approval_nonce)
            )),
            "{html}"
        );
    }

    /// The timestamps stay machine-readable on the element the client formats,
    /// so a page whose script never runs still shows the real values.
    #[test]
    #[serial_test::serial]
    fn detail_page_carries_absolute_timestamps_in_data_attributes() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let dir = TempDir::new().unwrap();
        let view = payment_view(&dir, false, NOW_MS);
        let html = render_detail_page(
            &view,
            &test_context(),
            &"c".repeat(64),
            &"d".repeat(64),
            &ConsentState::NotSettled,
            None,
            &neutral(),
        );
        assert!(
            html.contains(&format!(
                r#"data-created-ms="{}" data-expires-ms="{}""#,
                view.created_at_unix_ms, view.expires_at_unix_ms
            )),
            "{html}"
        );
        assert!(html.contains(r#"<b id="created-text">"#), "{html}");
        assert!(html.contains(r#"<b id="expires-text">"#), "{html}");
    }

    /// An expired entry says so in the warning treatment and offers only the
    /// destructive action.
    #[test]
    #[serial_test::serial]
    fn detail_page_expired_states_the_reason_as_a_warning() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let dir = TempDir::new().unwrap();
        let view = payment_view(&dir, false, u64::MAX);
        let html = render_detail_page(
            &view,
            &test_context(),
            &"c".repeat(64),
            &"d".repeat(64),
            &ConsentState::NotSettled,
            None,
            &neutral(),
        );
        assert!(html.contains(r#"<div class="notice warn">"#), "{html}");
        assert!(html.contains("This request has expired"), "{html}");
        assert!(!html.contains(r#"id="approve-btn""#), "{html}");
    }

    /// An MPP charge is denominated in a token contract's own base units and
    /// stays in them: the wallet does not know that token's decimal scale
    /// here, so a seven-decimal reading would misstate the amount.
    #[test]
    #[serial_test::serial]
    fn detail_page_mpp_charge_keeps_the_amount_in_base_units() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let dir = TempDir::new().unwrap();
        let view = mpp_charge_view(&dir);
        let html = render_detail_page(
            &view,
            &test_context(),
            &"c".repeat(64),
            &"d".repeat(64),
            &ConsentState::NotSettled,
            None,
            &neutral(),
        );
        assert!(
            html.contains("1000000 <small>base units of the token contract</small>"),
            "the charge must stay in the token's own base units: {html}"
        );
        assert!(
            !html.contains("0.1000000"),
            "a seven-decimal reading would state a value the charge does not carry: {html}"
        );
        assert!(html.contains(">Approve charge</button>"), "{html}");
        assert!(
            html.contains(&format!("Simulated fee (stroops, {SIMULATED_FEE_NOTE})")),
            "{html}"
        );
    }

    // ── Inbox page ───────────────────────────────────────────────────────

    /// The empty state carries the brand mark, which `/static/app.js` cannot
    /// build through `createElement`; it ships in the markup and is revealed
    /// exactly when the snapshot has no entries.
    #[test]
    fn inbox_empty_state_is_visible_only_when_the_island_is_empty() {
        let dir = TempDir::new().unwrap();

        let empty = render_inbox_page(&[], &[], false, 0, false, "d", &neutral());
        assert!(
            empty.contains(r#"<div class="empty" id="empty-state">"#),
            "{empty}"
        );
        assert!(empty.contains("All caught up &mdash; no approvals waiting."));

        let seeded = render_inbox_page(
            &[payment_view(&dir, false, NOW_MS)],
            &[],
            false,
            0,
            false,
            "d",
            &neutral(),
        );
        assert!(
            seeded.contains(r#"<div class="empty" id="empty-state" hidden>"#),
            "{seeded}"
        );
    }

    /// When the deployment shows the mark, the empty state's copy wears the
    /// winking face regardless of the page's own state. An unconfigured
    /// deployment shows the empty-state copy with no mark at all.
    #[test]
    fn inbox_empty_state_mark_carries_its_own_state_when_enabled() {
        let marked_html = render_inbox_page(&[], &[], false, 0, false, "d", &marked());
        assert!(
            marked_html.contains(r#"<span class="buddy-face" data-state="ok">"#),
            "{marked_html}"
        );

        let neutral_html = render_inbox_page(&[], &[], false, 0, false, "d", &neutral());
        assert!(
            !neutral_html.contains(r#"<span class="buddy-face""#),
            "{neutral_html}"
        );
        assert!(
            neutral_html.contains("All caught up"),
            "the empty state's copy stands on its own: {neutral_html}"
        );
    }

    #[test]
    fn inbox_page_has_the_header_bar_and_the_row_container() {
        let dir = TempDir::new().unwrap();
        let html = render_inbox_page(
            &[payment_view(&dir, false, NOW_MS)],
            &[],
            false,
            0,
            false,
            "d",
            &named(),
        );
        assert!(html.contains(r#"<header class="topbar">"#), "{html}");
        assert!(
            html.contains(r#"<div class="tb-word">Acme Ops</div>"#),
            "{html}"
        );
        assert!(html.contains(r#"<div id="inbox"></div>"#), "{html}");
    }

    fn assert_context_header(view: &PendingApprovalView) {
        let mut context = test_context();
        context.profile_name = "treasury <&\"".to_owned();
        context.chain_id = "stellar:mainnet".to_owned();
        context.endpoint_host = "https://context-rpc.example".to_owned();
        context.signer_account = Some("GSIGNER".to_owned());
        let html = render_detail_page(
            view,
            &context,
            &"c".repeat(64),
            &"d".repeat(64),
            &ConsentState::NotSettled,
            None,
            &neutral(),
        );
        for row in [
            "<dt>Profile</dt><dd>treasury &lt;&amp;&quot;</dd>",
            "<dt>Network</dt><dd>stellar:mainnet</dd>",
            "<dt>Endpoint</dt><dd>https://context-rpc.example</dd>",
            "<dt>Signer</dt><dd>GSIGNER</dd>",
        ] {
            assert!(
                html.contains(row),
                "{} missing {row}: {html}",
                view.kind_name
            );
        }
        context.signer_account = None;
        let html = render_detail_page(
            view,
            &context,
            "csrf",
            "activity",
            &ConsentState::NotSettled,
            None,
            &neutral(),
        );
        assert!(html.contains("<dt>Signer</dt><dd>(not enrolled)</dd>"));
    }

    /// A legacy claim page shows the envelope's source and no stored summary field.
    #[test]
    #[serial_test::serial]
    fn detail_page_renders_the_decoded_claim_source() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let dir = TempDir::new().unwrap();
        let view = claim_view(&dir);
        let html = render_detail_page(
            &view,
            &test_context(),
            "csrf",
            "activity",
            &ConsentState::NotSettled,
            None,
            &neutral(),
        );
        assert!(
            html.contains(&format!("<dt>Source</dt><dd>{SOURCE_G}</dd>")),
            "{html}"
        );
        assert!(!html.contains("stored summary"), "{html}");
        let dir = TempDir::new().unwrap();
        let view = payment_view(&dir, false, NOW_MS);
        let html = render_detail_page(
            &view,
            &test_context(),
            "csrf",
            "activity",
            &ConsentState::NotSettled,
            None,
            &neutral(),
        );
        assert!(
            html.contains(&format!("<dt>Source</dt><dd>{SOURCE_G}</dd>")),
            "{html}"
        );
    }

    /// A pending USDC trustline with the limit `limit_stroops`.
    fn trustline_entry(limit_stroops: Option<i64>) -> PendingApproval {
        fixtures::trustline_pending(
            SOURCE_G,
            "USDC",
            USDC_ISSUER_G,
            limit_stroops,
            100,
            42,
            "1000".to_owned(),
            DEFAULT_TTL_MS,
        )
    }

    fn trustline_view(dir: &TempDir) -> PendingApprovalView {
        let mut store = PendingApprovalStore::open(dir.path().join("trustline.toml")).unwrap();
        store
            .insert(trustline_entry(Some(123_456_789)), NOW_MS)
            .unwrap();
        store.snapshot(NOW_MS).remove(0)
    }

    #[test]
    #[serial_test::serial]
    fn trustline_detail_page_is_approvable_until_resolved() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let dir = TempDir::new().unwrap();
        let mut view = trustline_view(&dir);
        for (limit, shown, headline) in [
            (None, "unlimited", "Add or change USDC trustline"),
            (
                Some(0),
                "0 stroops (removes the trustline)",
                "Remove USDC trustline",
            ),
            (
                Some(9_007_199_254_740_993),
                "9007199254740993 stroops",
                "Add or change USDC trustline",
            ),
        ] {
            if let ApprovalSummaryView::Trustline { limit_stroops, .. } = &mut view.summary {
                *limit_stroops = limit;
            }
            let html = render_detail_page(
                &view,
                &test_context(),
                &"c".repeat(64),
                &"d".repeat(64),
                &ConsentState::NotSettled,
                None,
                &neutral(),
            );
            for text in [
                "TRUSTLINE",
                ">Approve trustline</button>",
                &format!(r#"<div class="d-amount">{headline}</div>"#),
                &format!("<dt>Issuer</dt><dd>{USDC_ISSUER_G}</dd>"),
                &format!(r#"<div class="addr">{SOURCE_G}</div>"#),
                shown,
                &format!("<dt>Source</dt><dd>{SOURCE_G}</dd>"),
                "<dt>Simulated fee (stroops)</dt><dd>100</dd>",
                "<dt>Simulated seq num</dt><dd>42</dd>",
            ] {
                assert!(html.contains(text), "missing {text}: {html}");
            }
            assert!(!html.contains(">Approve payment</button>"));
        }
        view.attested = true;
        let html = render_detail_page(
            &view,
            &test_context(),
            &"c".repeat(64),
            &"d".repeat(64),
            &ConsentState::NotSettled,
            None,
            &neutral(),
        );
        assert!(!html.contains(">Approve trustline</button>"));
        view.attested = false;
        view.expired = true;
        let html = render_detail_page(
            &view,
            &test_context(),
            &"c".repeat(64),
            &"d".repeat(64),
            &ConsentState::NotSettled,
            None,
            &neutral(),
        );
        assert!(!html.contains(">Approve trustline</button>"));
    }
    /// Every row of the claim summary stands inside its one facts list.
    #[test]
    fn claim_summary_says_asset_and_amount_are_not_signed() {
        let dir = TempDir::new().unwrap();
        let html = render_summary_html(&claim_view(&dir));
        let (before, list) = html.split_once("<dl class=\"facts\">").unwrap();
        assert!(!before.contains("<dt>"), "{html}");
        assert!(list.contains("<dt>Amount</dt>"), "{html}");
        assert_eq!(
            html.matches("not part of the signed claim transaction")
                .count(),
            2,
            "{html}"
        );
        assert!(!html.contains("500 stroops"), "{html}");
    }

    /// Stores `entry` and returns its snapshot view.
    fn view_of(entry: PendingApproval) -> PendingApprovalView {
        let dir = TempDir::new().unwrap();
        let mut store = PendingApprovalStore::open(dir.path().join("default.toml")).unwrap();
        store.insert(entry, NOW_MS).unwrap();
        store.snapshot(NOW_MS).remove(0)
    }

    #[test]
    fn muxed_destinations_keep_their_full_page_summary() {
        use stellar_agent_test_support::xdr_fixtures::{
            destination_transfer, muxed_contract_address,
        };
        for destination in [
            muxed_contract_address(),
            stellar_xdr::ScAddress::MuxedAccount(stellar_xdr::MuxedEd25519Account {
                id: 7,
                ed25519: stellar_xdr::Uint256([1; 32]),
            }),
        ] {
            let entry = PendingApproval::new_x402_pending(
                &[1; 32],
                &destination_transfer(destination.clone()),
                None,
                "1000".into(),
                DEFAULT_TTL_MS,
            )
            .unwrap();
            assert!(render_summary_html(&view_of(entry)).contains(&destination.to_string()));
        }
    }

    /// The inbox data island and the detail page carry the envelope's amount
    /// and destination when the stored summary fields name another payment.
    #[test]
    #[serial_test::serial]
    fn an_edited_entry_renders_the_envelope_amount() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut entry = fixtures::payment_pending(
            SOURCE_G,
            DEST_G,
            "XLM",
            75_000_000_000,
            None,
            100,
            3,
            process_uid_for_attestation().unwrap(),
            DEFAULT_TTL_MS,
        );
        let ApprovalKind::PaymentSimulated {
            summary_to,
            summary_amount_stroops,
            ..
        } = &mut entry.kind
        else {
            unreachable!()
        };
        OTHER_G.clone_into(summary_to);
        *summary_amount_stroops = 10_000;
        let view = view_of(entry);

        let html = render_detail_page(
            &view,
            &test_context(),
            &"c".repeat(64),
            &"d".repeat(64),
            &ConsentState::NotSettled,
            None,
            &neutral(),
        );
        assert!(html.contains("7500.0000000 XLM"), "{html}");
        assert!(html.contains("75000000000 stroops"), "{html}");
        assert!(
            html.contains(&format!(r#"<div class="addr">{DEST_G}</div>"#)),
            "{html}"
        );
        assert!(!html.contains(OTHER_G), "{html}");
        assert!(!html.contains("10000 stroops"), "{html}");

        let inbox = render_inbox_page(
            std::slice::from_ref(&view),
            &[],
            false,
            0,
            false,
            "d",
            &neutral(),
        );
        assert!(
            inbox.contains(r#""amount_stroops":"75000000000""#),
            "{inbox}"
        );
        assert!(inbox.contains(DEST_G), "{inbox}");
        assert!(!inbox.contains(OTHER_G), "{inbox}");
    }

    /// An entry whose stored digest is not its envelope's renders as
    /// inconsistent with no approve action and neither transaction's terms.
    #[test]
    #[serial_test::serial]
    fn an_inconsistent_entry_offers_only_reject() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut entry = fixtures::payment_pending(
            SOURCE_G,
            DEST_G,
            "XLM",
            1_000,
            None,
            100,
            1,
            process_uid_for_attestation().unwrap(),
            DEFAULT_TTL_MS,
        );
        let ApprovalKind::PaymentSimulated {
            envelope_xdr_b64, ..
        } = &mut entry.kind
        else {
            unreachable!()
        };
        *envelope_xdr_b64 = fixtures::payment_envelope(SOURCE_G, OTHER_G, "XLM", 9, None, 100, 1);
        let view = view_of(entry);
        assert!(!kind_is_approvable(&view.summary));
        assert_eq!(kind_pill(&view), ("INCONSISTENT".to_owned(), true));
        let html = render_detail_page(
            &view,
            &test_context(),
            &"c".repeat(64),
            &"d".repeat(64),
            &ConsentState::NotSettled,
            None,
            &neutral(),
        );
        assert!(html.contains(INCONSISTENT_NOTICE), "{html}");
        assert!(!html.contains("approve-btn"), "{html}");
        assert!(html.contains("reject-btn"), "{html}");
        assert!(html.contains(r#"data-expiry-form="absolute""#), "{html}");
        assert!(!html.contains(OTHER_G), "{html}");
        assert!(!html.contains(DEST_G), "{html}");
    }

    /// Both pages show the reason once, escaped, in a list of its own between the
    /// profile header and the summary, and no such row without a reason.
    #[test]
    #[serial_test::serial]
    fn both_pages_show_the_reason_escaped_in_its_own_list() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let dir = TempDir::new().unwrap();
        let mut view = payment_view(&dir, false, NOW_MS);
        let context = test_context();
        let pages = |view: &PendingApprovalView| {
            [
                render_detail_page(
                    view,
                    &context,
                    "aa",
                    "bb",
                    &ConsentState::NotSettled,
                    None,
                    &neutral(),
                ),
                render_presence_consent_page(
                    view,
                    &context,
                    &serde_json::json!({}),
                    None,
                    None,
                    None,
                    ConsentPageMode::Inbox,
                    &neutral(),
                ),
            ]
        };
        for html in pages(&view) {
            assert!(!html.contains("<dt>Reason</dt>"), "{html}");
        }
        view.reason = Some("<b>large\u{202e}</b>".to_owned());
        let list = format!(
            "{}\n      <dl class=\"facts\">\n        <dt>Reason</dt>\
             <dd>&lt;b&gt;large\\u{{202e}}&lt;/b&gt;</dd>\n      </dl>\n{}",
            render_context_header_html(&context),
            render_summary_html(&view)
        );
        for html in pages(&view) {
            assert!(html.contains(&list), "{html}");
            assert_eq!(html.matches("<dt>Reason</dt>").count(), 1, "{html}");
            assert!(!html.contains('\u{202e}'), "{html}");
        }
    }

    /// The notice of a contradictory entry offers a rejection only where the
    /// page has one, and a revocation only where a durable record exists.
    #[test]
    #[serial_test::serial]
    fn the_notice_of_an_inconsistent_entry_names_only_what_is_possible() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut view = view_of(fixtures::mpp_pending());
        view.summary = ApprovalSummaryView::Inconsistent {
            original_kind_name: "PaymentSimulated".to_owned(),
            reason: "test".to_owned(),
        };
        // A name that the shell and the page both have to quote.
        let protected = stellar_agent_core::approval::ApprovalContext::from_profile(
            r#"it's "a" <b>"#,
            &stellar_agent_core::profile::schema::Profile::builder_mainnet(
                "https://rpc.example",
                "svc",
                "default",
                "nonce",
                "default",
            )
            .build(),
        );
        assert!(protected.requirements().is_protected());
        let command = format!(
            "<code>stellar-agent approve revoke --id {} --profile \
             &#x27;it&#x27;&quot;&#x27;&quot;&#x27;s &quot;a&quot; &lt;b&gt;&#x27;</code>",
            view.approval_nonce
        );
        let page = |decisions| DetailSurface::Loopback {
            activity_csrf_hex: "",
            decisions,
        };
        for (attested, context, surface, reject, revoke) in [
            (false, &test_context(), page(true), true, false),
            (false, &protected, DetailSurface::Remote, true, false),
            (false, &protected, page(false), false, false),
            (true, &test_context(), page(true), false, false),
            (true, &protected, page(true), false, true),
            (true, &protected, page(false), false, true),
            (true, &protected, DetailSurface::Remote, false, true),
            (false, &protected, DetailSurface::SignedOrigin, false, false),
            (true, &protected, DetailSurface::SignedOrigin, false, true),
        ] {
            view.attested = attested;
            let notice = status_notice_html(&view, context, surface);
            let case = format!("{attested} {surface:?}: {notice}");
            assert!(notice.contains(INCONSISTENT_MESSAGE), "{case}");
            assert_eq!(notice.contains("Reject it."), reject, "{case}");
            assert_eq!(notice.contains("approve revoke"), revoke, "{case}");
            assert_eq!(notice.contains(&command), revoke, "{case}");
            assert_eq!(notice.contains("already recorded"), attested, "{case}");
            assert_eq!(
                notice.ends_with("</code> on the wallet host.</div>"),
                revoke && matches!(surface, DetailSurface::SignedOrigin),
                "{case}"
            );
        }
    }

    /// Every summary value renders control characters as visible escapes,
    /// HTML-escaped, never raw.
    #[test]
    fn summary_values_render_control_characters_as_escapes() {
        let memo = "\u{1b}[2K<b>\u{9b}\u{7}";
        let envelope =
            fixtures::payment_envelope(SOURCE_G, DEST_G, "XLM", 1_000, Some(memo), 100, 1);
        let entry = PendingApproval::new_payment_pending(
            envelope.clone(),
            envelope.as_bytes(),
            DEST_G.to_owned(),
            1_000,
            "XLM".to_owned(),
            None,
            100,
            1,
            process_uid_for_attestation().unwrap(),
            DEFAULT_TTL_MS,
        )
        .unwrap();
        let html = render_summary_html(&view_of(entry));
        assert!(
            html.contains(r"<dt>Memo</dt><dd>text &quot;\u{1b}[2K&lt;b&gt;\u{9b}\u{7}&quot;</dd>"),
            "{html}"
        );
        for raw in ['\u{1b}', '\u{9b}', '\u{7}'] {
            assert!(!html.contains(raw), "{raw:?} {html}");
        }
        assert_eq!(escape_value("a\u{202e}b<"), r"a\u{202e}b&lt;");
    }
    fn assert_edited_mpp_inconsistent(edit_amount: bool) {
        let mut entry = fixtures::mpp_pending();
        if let ApprovalKind::MppChargeSimulated {
            amount, recipient, ..
        } = &mut entry.kind
        {
            if edit_amount {
                *amount = "7".to_owned();
            } else {
                *recipient = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM".to_owned();
            }
        }
        let view = view_of(entry);
        assert!(matches!(
            view.summary,
            ApprovalSummaryView::Inconsistent { .. }
        ));
        assert!(!kind_is_approvable(&view.summary));
        let html = render_detail_page(
            &view,
            &test_context(),
            &"c".repeat(64),
            &"d".repeat(64),
            &ConsentState::NotSettled,
            None,
            &neutral(),
        );
        assert!(html.contains(INCONSISTENT_NOTICE), "{html}");
        let json = pending_json_value(&[view]);
        assert_eq!(json[0]["summary"]["kind"], "inconsistent");
    }
    #[test]
    #[serial_test::serial]
    fn edited_mpp_amount_renders_inconsistent() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        assert_edited_mpp_inconsistent(true);
    }
    #[test]
    #[serial_test::serial]
    fn edited_mpp_recipient_renders_inconsistent() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        assert_edited_mpp_inconsistent(false);
    }

    /// The three summaries of a closed or inconsistent entry that was `name`.
    fn closed_summaries(name: &str) -> [ApprovalSummaryView; 3] {
        [
            ApprovalSummaryView::Inconsistent {
                original_kind_name: name.to_owned(),
                reason: "test".to_owned(),
            },
            ApprovalSummaryView::Rejected {
                original_kind_name: name.to_owned(),
            },
            ApprovalSummaryView::Consumed {
                original_kind_name: name.to_owned(),
                tx_hash_redacted: "abababab...abababab".to_owned(),
                outcome: "unknown".to_owned(),
            },
        ]
    }

    #[test]
    fn the_card_names_a_closed_request_in_words() {
        let mut view = view_of(fixtures::mpp_pending());
        for (name, shown) in fixtures::SHOWN_KIND_NAMES {
            let shown = if shown.contains('\u{1b}') {
                r"&lt;b&gt;\u{202e}\u{1b}[2K"
            } else {
                shown
            };
            for (summary, label) in
                closed_summaries(name)
                    .into_iter()
                    .zip(["Kind", "Rejected kind", "Spent kind"])
            {
                view.summary = summary;
                let html = render_summary_html(&view);
                let row = format!("<dt>{label}</dt><dd>{shown}</dd>");
                assert!(html.contains(&row), "missing {row}: {html}");
                assert!(
                    !html.contains("<b>") && !html.contains('\u{202e}'),
                    "{html}"
                );
            }
        }
    }

    /// The inbox JSON with the fields that only the display needs, which the
    /// JavaScript test renders.
    const INBOX_DISPLAY_FIXTURE: &str = include_str!("web/testdata/inbox_display.json");

    /// The inbox JSON gives each closed kind in words and each trustline limit as
    /// text. The view that the CLI prints as JSON has neither field.
    #[test]
    fn inbox_json_display_fixture() {
        let limits = [
            None,
            Some(0),
            Some(123_456_789),
            Some(9_007_199_254_740_993),
            Some(i64::MAX),
        ]
        .map(|limit| view_of(trustline_entry(limit)));
        let closed = fixtures::SHOWN_KIND_NAMES
            .into_iter()
            .flat_map(|(name, _)| {
                closed_summaries(name)
                    .into_iter()
                    .zip([name, "Rejected", "Consumed"])
            })
            .map(|(summary, kind_name)| {
                let mut view = limits[0].clone();
                view.summary = summary;
                view.kind_name = kind_name;
                view
            });
        let mut views: Vec<_> = limits.iter().cloned().chain(closed).collect();
        for (index, view) in views.iter_mut().enumerate() {
            view.approval_nonce = format!("fixture-nonce-{index}");
            view.created_at_unix_ms = NOW_MS;
            view.expires_at_unix_ms = NOW_MS + DEFAULT_TTL_MS;
            let cli = serde_json::to_string(view).unwrap();
            assert!(
                !cli.contains("limit_text") && !cli.contains("original_kind_text"),
                "{cli}"
            );
        }
        let json = pending_json_value(&views);
        let expected: serde_json::Value = serde_json::from_str(INBOX_DISPLAY_FIXTURE).unwrap();
        assert!(json == expected, "{json}");
    }

    /// Rule name and summary the bidi fixture binds through the constructor.
    const INBOX_BIDI_RULE_TEXT: &str = "caf\u{e9}\u{202e}rule";
    /// Fixed vector from `inbox_json_bidi_fixture`, the JSON the JavaScript test renders.
    const INBOX_BIDI_FIXTURE: &str = include_str!("web/testdata/inbox_bidi.json");

    /// The inbox JSON of a rule name, a summary line and a memo holding
    /// U+202E carries each as the visible escape, and equals the checked-in
    /// fixture the JavaScript test reads.
    #[test]
    fn inbox_json_bidi_fixture() {
        let dir = TempDir::new().unwrap();
        let rule = rule_proposal_view_with_text(&dir, INBOX_BIDI_RULE_TEXT, INBOX_BIDI_RULE_TEXT);
        let payment = view_of(fixtures::payment_pending(
            SOURCE_G,
            DEST_G,
            "XLM",
            1000,
            Some("memo\u{202e}"),
            100,
            1,
            "1000".to_owned(),
            DEFAULT_TTL_MS,
        ));
        let mut views = [rule, payment];
        for (index, view) in views.iter_mut().enumerate() {
            view.approval_nonce = format!("fixture-nonce-{index}");
            view.created_at_unix_ms = NOW_MS;
            view.expires_at_unix_ms = NOW_MS + DEFAULT_TTL_MS;
        }
        let json = pending_json_value(&views);
        let expected: serde_json::Value = serde_json::from_str(INBOX_BIDI_FIXTURE).unwrap();
        assert!(
            json == expected,
            "{}",
            serde_json::to_string_pretty(&json).unwrap()
        );
        assert_eq!(json[0]["summary"]["summary_line"], "caf\u{e9}\\u{202e}rule");
        assert_eq!(
            json[0]["summary"]["definition"]["name"],
            "caf\u{e9}\\u{202e}rule"
        );
        assert_eq!(json[1]["summary"]["memo"]["value"], "memo\\u{202e}");
        assert!(!json.to_string().contains('\u{202e}'));
    }

    #[test]
    fn the_gate_summary_shows_version_shasum_and_install_id() {
        let dir = TempDir::new().unwrap();
        let mut view = toolset_first_invoke_gate_view(&dir);
        if let ApprovalSummaryView::ToolsetFirstInvokeGate {
            package_version, ..
        } = &mut view.summary
        {
            *package_version = "1.0.0<test>".to_owned();
        }
        let html = render_summary_html(&view);
        assert!(html.contains("1.0.0&lt;test&gt;"));
        assert!(html.contains(&"d".repeat(12)));
        assert!(!html.contains(&"d".repeat(13)));
        assert!(html.contains(&"a".repeat(32)));
    }

    const CONSENT_G: &str = "GDK5LVOV2XK5LVOV2XK5LVOV2XK5LVOV2XK5LVOV2XK5LVOV2XK5LCRG";
    const CONSENT_MMAX: &str =
        "MDK5LVOV2XK5LVOV2XK5LVOV2XK5LVOV2XK5LVOV2XK5LVOV2XK5L7777777777774ZMO";

    fn gate_to(destination: &str) -> PendingApproval {
        PendingApproval::new_toolset_first_invoke_gate_pending(
            "pay-tools".to_owned(),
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

    /// The page shows the complete G and maximum-ID M destination of a
    /// toolset grant, with a base row for M only.
    #[test]
    fn toolset_consent_shows_the_complete_destination() {
        let html = render_summary_html(&view_of(gate_to(CONSENT_G)));
        assert!(
            html.contains(&format!(
                "Destination</div>\n      <div class=\"addr\">{CONSENT_G}</div>"
            )),
            "{html}"
        );
        assert!(!html.contains("GDK5L...5LCRG"), "{html}");
        assert!(!html.contains("Base account"), "{html}");
        let html = render_summary_html(&view_of(gate_to(CONSENT_MMAX)));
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
    }

    /// The page of a payment to the maximum-ID M shows the complete address
    /// and its base row.
    #[test]
    fn payment_consent_shows_the_complete_destination() {
        let html = render_summary_html(&view_of(fixtures::payment_pending(
            SOURCE_G,
            CONSENT_MMAX,
            "XLM",
            2_500_000,
            None,
            100,
            42,
            process_uid_for_attestation().unwrap(),
            DEFAULT_TTL_MS,
        )));
        assert!(html.contains(CONSENT_MMAX), "{html}");
        assert!(
            html.contains(&format!(
                "Base account</div>\n      <div class=\"addr\">{CONSENT_G}</div>"
            )),
            "{html}"
        );
    }

    /// A destination with markup, control, and multibyte text renders
    /// escaped through `address_block`.
    #[test]
    fn malformed_consent_terms_render_escaped() {
        let mut view = view_of(gate_to(CONSENT_MMAX));
        if let ApprovalSummaryView::ToolsetFirstInvokeGate { destination, .. } = &mut view.summary {
            "M<b>\u{e9}\u{202e}".clone_into(destination);
        }
        let html = render_summary_html(&view);
        assert!(html.contains("M&lt;b&gt;\u{e9}"), "{html}");
        assert!(
            !html.contains("<b>") && !html.contains('\u{202e}'),
            "{html}"
        );
    }
}
