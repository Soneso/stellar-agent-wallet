//! Server-rendered HTML for the remote-approval pages.
//!
//! Four pages are rendered server-side: the login page (`GET /`), the
//! enrollment helper page (`GET /enroll`), the inbox shell (`GET /inbox`),
//! and the per-approval detail page (`GET /approval/{nonce}`). Mirrors the
//! loopback approval-inbox server's
//! `stellar-agent-approval-ui::templates` convention: dynamic values are
//! embedded only through a `<script type="application/json">` data island,
//! never inline JS — the browser does not execute `application/json`
//! content, so the embedded values cannot escalate to script execution. All
//! executable logic lives in the same-origin `/static/login.js` or
//! `/static/app.js`, keeping the CSP at `script-src 'self'` with no
//! `'unsafe-inline'`.
//!
//! Summary rows render challenge-bound entry data from `PendingApprovalView`.
//! Header rows come from the serving profile. The profile and network rows
//! are inputs of the view digest the challenge covers; the endpoint authority
//! and enrolled signer rows are display context.
//!
//! Every summary value that reaches the HTML body (asset codes, memos,
//! addresses) passes through `stellar_agent_approval_ui::escape_value`:
//! control and direction-override characters become visible escapes, then the
//! text is HTML-escaped. The data-island JSON is escaped via
//! [`json_data_island`].
//!
//! # Presentation
//!
//! The shared identity from [`stellar_agent_loopback_http::brand`] — inline
//! stylesheet, inline mark, no fetched asset — so this surface looks like the
//! loopback one rather than like a third-party site. The trust line differs:
//! this listener is reachable over a private network, so it states
//! self-hosting rather than loopback.

use stellar_agent_core::approval::{ApprovalSummaryView, PendingApprovalView};
// The approval rendering is `stellar-agent-approval-ui`'s: one definition of
// the decision card, the kind pill, the button label, and the escaping, so the
// two approval surfaces cannot present the same entry differently.
use stellar_agent_approval_ui::{
    DETAIL_STYLE, INBOX_STYLE, INCONSISTENT_NOTICE, approve_button_label, html_escape, kind_pill,
    render_expiry_html, render_rule_proposal_definition_html, render_summary_html,
};
use stellar_agent_loopback_http::brand::{BRAND_STYLE, PageIdentity, TRUST_LINE_SELF_HOSTED};

// ─────────────────────────────────────────────────────────────────────────────
// Page-local styling and shared fragments
// ─────────────────────────────────────────────────────────────────────────────

/// Card-only rules: the pre-authentication pages' single wide action button.
const CARD_STYLE: &str = r"
.card-btn {
  width: 100%;
  border-radius: 10px;
  padding: 13px 0;
  font-size: 15px;
  font-weight: 700;
  border: none;
  cursor: pointer;
  font-family: inherit;
  background: var(--ink-navy);
  color: #ffffff;
  margin-top: 16px;
}
.outputs { margin-top: 18px; text-align: left; }
.outputs p { font-size: 11px; font-weight: 700; letter-spacing: .8px; text-transform: uppercase; color: var(--muted-blue); margin: 12px 0 4px; }
.outputs textarea { width: 100%; }
";

/// Serialise `value` to JSON safe to embed inside a
/// `<script type="application/json">` element.
///
/// `serde_json` performs JSON-string escaping; `<`, `>`, and `&` are then
/// replaced with their `\uXXXX` forms so the text can never contain a literal
/// `</script>` sequence, while remaining valid JSON for `JSON.parse`.
fn json_data_island(value: &serde_json::Value) -> String {
    value
        .to_string()
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026")
}

/// Returns `true` when a kind can be approved (attested / consented) from
/// this UI. Passkey kinds and rejected tombstones are informational here.
#[must_use]
fn kind_is_approvable(summary: &ApprovalSummaryView) -> bool {
    matches!(
        summary,
        ApprovalSummaryView::Payment { .. }
            | ApprovalSummaryView::Claim { .. }
            | ApprovalSummaryView::Trustline { .. }
            | ApprovalSummaryView::ToolsetFirstInvokeGate { .. }
            | ApprovalSummaryView::TrustlineClawbackOptIn { .. }
            | ApprovalSummaryView::RuleProposal { .. }
            | ApprovalSummaryView::MppCharge { .. }
    )
}

/// Selects the login script and its validated continuation.
#[derive(Clone, Copy)]
pub(crate) enum LoginMode<'a> {
    Testnet,
    Signed { destination: &'a str },
}

/// Renders the public login page with the script for its listener mode.
#[must_use]
pub(crate) fn render_login_page(
    rp_id: &str,
    identity: &PageIdentity,
    mode: LoginMode<'_>,
) -> String {
    let (credential, status, script, destination) = match mode {
        LoginMode::Testnet => (
            "the passkey you enrolled for this wallet",
            "registered",
            "login.js",
            String::new(),
        ),
        LoginMode::Signed { destination } => (
            "a passkey admitted by the signed policy",
            "policy",
            "signed-login.js",
            format!(
                "<script type=\"application/json\" id=\"login-destination\">{}</script>\n",
                json_data_island(&serde_json::json!({"destination": destination}))
            ),
        ),
    };
    let rp_id = html_escape(rp_id);
    let title = identity.page_title("Sign in to approve");
    let card_header = identity.card_header_html();
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{title}</title>
  <style>{BRAND_STYLE}{CARD_STYLE}</style>
</head>
<body>
  <main class="page">
    <div class="card">
{card_header}
      <h1>Sign in to approve</h1>
      <p class="lead">Connecting to <code class="chip">{rp_id}</code>. Confirm with
         {credential} to see the requests waiting for
         your decision.</p>
      <div class="status" id="status">Sign in with your {status} passkey to view pending approvals.</div>
      <button class="card-btn" id="login-btn" type="button">Sign in with passkey</button>
      <p class="help">Only a passkey this wallet already allows can sign in. A
         failed attempt reveals nothing about what is pending.</p>
{TRUST_LINE_SELF_HOSTED}
    </div>
  </main>
  <script src="/static/{script}"></script>
{destination}</body>
</html>"#
    )
}

/// Renders the passkey-enrollment helper page (`GET /enroll`). No session
/// required — enrollment must happen BEFORE any session exists, so this is
/// pre-authentication by necessity, like the login page.
///
/// A WebAuthn credential is bound to its `rp.id` at creation time: the
/// caller origin's effective domain must be a registrable-suffix match for
/// `rp.id` (WebAuthn Level 2 §5.1.3), and a `file://` page has no effective
/// domain at all. Only a page served from `https://<rp_id>` can create a
/// credential later usable against this listener — the reason this page has
/// to be served here rather than run from a local file.
///
/// The rendered page never persists anything: `/static/enroll.js` runs
/// `navigator.credentials.create()` client-side and displays the resulting
/// credential id and public key for the operator to copy into the
/// loopback-only `approve operator enroll` CLI command (see the crate-level
/// "Enrollment stays loopback-only" note). There is no corresponding write
/// endpoint on this surface.
#[must_use]
pub(crate) fn render_enroll_page(rp_id: &str, identity: &PageIdentity) -> String {
    let rp_id_escaped = html_escape(rp_id);
    let title = identity.page_title("Enroll a passkey");
    let card_header = identity.card_header_html();
    let data_island = json_data_island(&serde_json::json!({ "rp_id": rp_id }));

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{title}</title>
  <style>{BRAND_STYLE}{CARD_STYLE}</style>
</head>
<body>
  <main class="page">
    <div class="card">
{card_header}
      <h1>Enroll a passkey</h1>
      <p class="lead">Registering against <code class="chip">{rp_id_escaped}</code>.
         This page creates a new passkey and shows the values needed to enroll
         it.</p>
      <div class="status" id="status">Click below and complete your platform's passkey prompt.</div>
      <button class="card-btn" id="enroll-btn" type="button">Create passkey</button>
      <div class="outputs" id="result"></div>
      <p class="help">This page saves nothing itself &mdash; run the printed
         <code>approve operator enroll</code> command on the wallet host to
         finish enrollment.</p>
{TRUST_LINE_SELF_HOSTED}
    </div>
  </main>
  <script type="application/json" id="enroll-data">{data_island}</script>
  <script src="/static/enroll.js"></script>
</body>
</html>"#
    )
}

/// Renders a minimal, uniform message page for a pre-auth refusal (e.g. the
/// enrollment page's rate limiter) — the same styling and no-inline-script
/// discipline as every other server-rendered page in this crate, so a
/// refusal never looks different from a normal page to the operator.
#[must_use]
pub(crate) fn render_message_page(title: &str, message: &str, identity: &PageIdentity) -> String {
    let title_escaped = html_escape(title);
    let message_escaped = html_escape(message);
    let page_title = identity.page_title(title);
    let card_header = identity.card_header_html();
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{page_title}</title>
  <style>{BRAND_STYLE}</style>
</head>
<body>
  <main class="page">
    <div class="card">
{card_header}
      <h1>{title_escaped}</h1>
      <p class="lead">{message_escaped}</p>
{TRUST_LINE_SELF_HOSTED}
    </div>
  </main>
</body>
</html>"#
    )
}

/// Renders the inbox shell page (`GET /inbox`, session-gated).
///
/// Seeds the current snapshot into `#pending-data`; `/static/app.js`
/// re-fetches `/pending.json` every two seconds and updates the rows and the
/// title badge.
///
/// The empty state is always present in the markup, because `/static/app.js`
/// composes rows through `createElement` and cannot introduce the brand mark
/// itself. It carries the `hidden` attribute when the seeded snapshot has
/// entries; the script toggles that attribute on every refresh.
#[must_use]
pub(crate) fn render_inbox_page(
    pending: &[PendingApprovalView],
    identity: &PageIdentity,
) -> String {
    let data_island = json_data_island(
        &serde_json::json!({ "pending": stellar_agent_approval_ui::pending_json_value(pending) }),
    );
    let title = identity.page_title("Approvals");
    let topbar = identity.topbar_html("Approvals");
    let empty_mark = identity.empty_state_mark_html();
    let empty_hidden = if pending.is_empty() { "" } else { " hidden" };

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
    <p class="sub" id="status">Loading&hellip;</p>
    <div id="inbox"></div>
    <div class="empty" id="empty-state"{empty_hidden}>
      {empty_mark}
      <p>All caught up &mdash; no approvals waiting.</p>
    </div>
  </main>
  <script type="application/json" id="pending-data">{data_island}</script>
  <script src="/static/app-shared.js"></script>
  <script src="/static/app.js"></script>
</body>
</html>"#
    )
}

/// Renders a clean "not found in queue" page (HTTP 200, authenticated UX
/// case).
///
/// The page holds no form of the requested nonce: the lookup refused it.
#[must_use]
pub(crate) fn render_not_found_page(identity: &PageIdentity) -> String {
    let title = identity.page_title("Approval not found");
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
      <h1>Approval not found</h1>
      <p class="lead">Approval nonce must identify a pending approval; return to the inbox and
         select an available request.</p>
      <p class="help"><a class="back" href="/inbox">&larr; Back to inbox</a></p>
{TRUST_LINE_SELF_HOSTED}
    </div>
  </main>
</body>
</html>"#
    )
}

/// Renders the per-approval detail page (`GET /approval/{{nonce}}`,
/// session-gated).
///
/// Every field of the entry's redacted view is rendered server-side. The
/// CSRF value and the nonce ride in the `#approval-data` island so
/// `/static/app.js` can drive the full ceremony (mint the action challenge,
/// run `navigator.credentials.get`, POST the decision); the response JSON
/// (including any surfaced attestation blob) is rendered into the result
/// container by the JS.
///
/// `view_digest_hex` is the hex [`approval_view_digest`] of the entry `view`
/// was rendered from, read from the same store handle. The island carries it
/// as `view_digest` when the page offers Approve and `null` otherwise. An
/// approve sends it to the challenge route, which mints a challenge only for
/// the digest of the current entry and binds the challenge to it, so the
/// passkey assertion commits to the terms this page rendered.
///
/// [`approval_view_digest`]: stellar_agent_core::approval::approval_view_digest
///
/// The two absolute unix-millisecond timestamps are rendered as text AND as
/// `data-created-ms` / `data-expires-ms` attributes. With `data-expiry-form`,
/// `/static/app-shared.js` reads them to format timestamps and the remaining
/// approval duration. The raw values survive if the script does not run.
#[must_use]
pub(crate) fn render_detail_page(
    view: &PendingApprovalView,
    context: &stellar_agent_core::approval::ApprovalContext,
    csrf_hex: &str,
    attestation_blob: Option<&str>,
    view_digest_hex: Option<&str>,
    identity: &PageIdentity,
) -> String {
    let approvable = kind_is_approvable(&view.summary) && !view.expired && !view.attested;
    let summary_html = render_summary_html(view);
    let context_html = stellar_agent_approval_ui::render_context_header_html(context);
    // The full rule definition (context callout, signer table, policy
    // table, override warnings) is not dt/dd-shaped, so it renders as its
    // own block AFTER the `<dl>` closes rather than inside `summary_html`.
    let rule_proposal_extra_html = match &view.summary {
        ApprovalSummaryView::RuleProposal { definition, .. } => format!(
            "<div class=\"ruledef\">\n{}</div>",
            render_rule_proposal_definition_html(definition)
        ),
        _ => String::new(),
    };

    let (kind_label, kind_is_passkey) = kind_pill(view);
    let kind_class = if kind_is_passkey { "kind warn" } else { "kind" };

    // The neutral (pending) state carries no notice: the expiry line already
    // states where the request stands. A notice appears only when the entry
    // can no longer be approved, so it never competes with the decision.
    let status_notice = if view.attested {
        r#"<div class="notice">Already resolved &mdash; consent for this request is recorded.</div>"#
    } else if matches!(view.summary, ApprovalSummaryView::Rejected { .. }) {
        r#"<div class="notice">This request was rejected. Nothing was signed.</div>"#
    } else if matches!(view.summary, ApprovalSummaryView::Consumed { .. }) {
        r#"<div class="notice">This approval was already spent on a submission. There is nothing left to decide; ask the wallet what became of that transaction.</div>"#
    } else if matches!(view.summary, ApprovalSummaryView::Inconsistent { .. }) {
        INCONSISTENT_NOTICE
    } else if view.expired {
        r#"<div class="notice warn">This request has expired. It can only be rejected now.</div>"#
    } else {
        ""
    };

    let attested_block = match (view.attested, attestation_blob) {
        (true, Some(blob)) => format!(
            "<div class=\"attested\">\n\
             <h2>Recorded attestation</h2>\n\
             <p>This approval was already recorded. Present this attestation to \
             the matching commit tool:</p>\n\
             <textarea class=\"output\" readonly rows=\"3\">{}</textarea>\n\
             </div>",
            html_escape(blob)
        ),
        _ => String::new(),
    };

    let actions = if approvable {
        format!(
            r#"<div class="actions" id="actions">
        <button class="btn approve" id="approve-btn" type="button">{}</button>
        <button class="btn reject" id="reject-btn" type="button">Reject</button>
      </div>
      <p class="caution">Approve only if you expected this request. Nothing is signed until you decide.</p>"#,
            html_escape(approve_button_label(&view.summary))
        )
    } else if view.attested
        || matches!(
            view.summary,
            ApprovalSummaryView::Rejected { .. } | ApprovalSummaryView::Consumed { .. }
        )
    {
        // A spent approval is settled. Offering a reject would present an
        // action that changes nothing, on an entry whose outcome the chain
        // already owns.
        String::new()
    } else {
        // Expired-not-yet-resolved and informational (e.g. passkey) kinds:
        // still allow a reject to tombstone the entry, matching the loopback
        // approval-inbox server's identical posture.
        r#"<div class="actions" id="actions">
        <button class="btn reject" id="reject-btn" type="button">Reject</button>
      </div>"#
            .to_owned()
    };

    let expiry_line = render_expiry_html(view, false);

    let data_island = json_data_island(&serde_json::json!({
        "nonce": view.approval_nonce,
        "csrf": csrf_hex,
        "approvable": approvable,
        "view_digest": if approvable { view_digest_hex } else { None },
    }));
    let title = identity.page_title("Approval detail");
    let topbar = identity.topbar_html("Approvals");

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
    <a class="back" href="/inbox">&larr; Back to inbox</a>
    <div class="decision">
      <div class="d-kind">
        <span class="{kind_class}">{kind_label}</span>
        <span class="d-origin">requested by your wallet agent</span>
      </div>
      {status_notice}
{context_html}
{summary_html}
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
</html>"#,
        kind_class = kind_class,
        kind_label = html_escape(&kind_label),
        status_notice = status_notice,
        expiry_line = expiry_line,
        summary_html = summary_html,
        rule_proposal_extra_html = rule_proposal_extra_html,
        attested_block = attested_block,
        actions = actions,
        data_island = data_island,
    )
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
    /// any page.
    const MARK_PATH_DATA: &str = r##"d="M40 84 Q60 100 80 84""##;

    /// Build a payment view via a real store snapshot, with a memo carrying
    /// a `<script>` breakout attempt to exercise HTML escaping.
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

    #[test]
    fn json_data_island_neutralises_script_breakout() {
        let out = json_data_island(&serde_json::json!({ "k": "a</script><b>&c" }));
        assert!(!out.contains("</script>"));
        let parsed: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(parsed["k"], "a</script><b>&c");
    }

    /// A bidirectional override inside a rendered value is neutralised.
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
            None,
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
    fn login_page_has_rp_id_and_login_js() {
        let html = render_login_page("wallet.internal", &neutral(), LoginMode::Testnet);
        assert!(html.contains("wallet.internal"));
        assert!(html.contains(r#"src="/static/login.js""#));
        assert!(!html.contains("<script>"), "no inline script allowed");
    }

    #[test]
    fn login_page_escapes_rp_id() {
        let html = render_login_page("<script>x</script>", &neutral(), LoginMode::Testnet);
        assert!(!html.contains("<script>x</script>"));
        assert!(html.contains("&lt;script&gt;"));
    }

    #[test]
    fn enroll_page_has_rp_id_and_enroll_js() {
        let html = render_enroll_page("wallet.internal", &neutral());
        assert!(html.contains("wallet.internal"));
        assert!(html.contains(r#""rp_id":"wallet.internal""#));
        assert!(html.contains(r#"src="/static/enroll.js""#));
        assert!(html.contains(r#"id="enroll-data""#));
        assert!(!html.contains("<script>"), "no inline script allowed");
    }

    #[test]
    fn enroll_page_escapes_rp_id_in_html_and_neutralises_it_in_json_island() {
        let html = render_enroll_page("<script>x</script>", &neutral());
        // The visible <code>{rp_id}</code> text must be HTML-escaped.
        assert!(html.contains("&lt;script&gt;x&lt;/script&gt;"));
        // The JSON data island independently neutralises `<` and `>` via
        // `json_data_island`'s substitution, so no literal `<script>`
        // breakout is reachable through either rendering path.
        assert!(!html.contains("<script>x</script>"));
        assert!(html.contains("\\u003cscript\\u003ex\\u003c/script\\u003e"));
    }

    #[test]
    fn message_page_escapes_title_and_message() {
        let html = render_message_page("Too <b>many</b>", "Wait & retry", &neutral());
        assert!(html.contains("Too &lt;b&gt;many&lt;/b&gt;"));
        assert!(html.contains("Wait &amp; retry"));
        assert!(!html.contains("<b>many</b>"));
    }

    #[test]
    fn inbox_page_has_data_island_and_app_js() {
        let dir = TempDir::new().unwrap();
        let html = render_inbox_page(&[payment_view(&dir, false, NOW_MS)], &neutral());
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
            None,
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
    fn detail_page_expired_offers_reject_only() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let dir = TempDir::new().unwrap();
        let view = payment_view(&dir, false, u64::MAX);
        assert!(view.expired);
        let html = render_detail_page(
            &view,
            &test_context(),
            &"c".repeat(64),
            None,
            None,
            &neutral(),
        );
        assert!(html.contains("expired"));
        assert!(!html.contains("id=\"approve-btn\""));
        assert!(html.contains("id=\"reject-btn\""));
    }

    #[test]
    #[serial_test::serial]
    fn detail_page_attested_shows_blob() {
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
            Some("BLOB123"),
            None,
            &neutral(),
        );
        assert!(html.contains("BLOB123"));
        assert!(!html.contains("id=\"approve-btn\""));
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

    // ── Fixture builders ─────────────────────────────────────────────────
    //
    // One entry per approval kind, so the pins below cover every variant the
    // hoisted renderer handles rather than the three this surface happened to
    // exercise first.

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

    /// Builds a `RuleProposalSimulated` view.
    ///
    /// Carries no policy entry, unlike the loopback crate's fixture: the
    /// policy-table rendering lives in the shared
    /// `render_rule_proposal_definition_html`, which that crate pins across
    /// every branch. What this surface needs from a fixture is the kind and
    /// the decision-card wiring around it.
    fn rule_proposal_view(dir: &TempDir) -> PendingApprovalView {
        use stellar_agent_core::approval::{
            ContextRuleProposalSnapshot, RuleProposalContextType, RuleProposalSigner,
        };

        let definition = ContextRuleProposalSnapshot::new(
            RuleProposalContextType::Default,
            "spend-daily".to_owned(),
            None,
            vec![RuleProposalSigner::delegated(
                "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
                true,
            )],
            vec![],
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
            "Default rule \"spend-daily\"".to_owned(),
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
            None,
            None,
            &neutral(),
        );
        assert!(html.contains(r#"id="reject-btn""#));
        assert!(!html.contains(r#"id="approve-btn""#));
    }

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
            None,
            None,
            &neutral(),
        );
        assert!(!html.contains(r#"id="approve-btn""#));
        assert!(!html.contains(r#"id="reject-btn""#));
    }

    #[test]
    fn render_not_found_page_states_the_check_and_links_inbox() {
        let html = render_not_found_page(&neutral());
        assert!(html.contains(
            "Approval nonce must identify a pending approval; return to the inbox and\n         \
             select an available request."
        ));
        assert!(html.contains(r#"href="/inbox""#));
        assert!(html.contains("Approval not found"));
    }

    // ── Design surface and per-deployment identity ───────────────────────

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

    fn every_page(dir: &TempDir, identity: &PageIdentity) -> Vec<(&'static str, String)> {
        let view = payment_view(dir, false, NOW_MS);
        vec![
            (
                "login",
                render_login_page("wallet.internal", identity, LoginMode::Testnet),
            ),
            ("enroll", render_enroll_page("wallet.internal", identity)),
            (
                "message",
                render_message_page("Too many requests", "Wait and retry.", identity),
            ),
            (
                "inbox",
                render_inbox_page(std::slice::from_ref(&view), identity),
            ),
            ("empty inbox", render_inbox_page(&[], identity)),
            (
                "detail",
                render_detail_page(
                    &view,
                    &test_context(),
                    &"c".repeat(64),
                    None,
                    None,
                    identity,
                ),
            ),
            ("not found", render_not_found_page(identity)),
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

    /// An unconfigured deployment serves no project identity. The remote
    /// surface is the one an operator reaches from a phone on someone else's
    /// deployment, so the default matters most here.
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

    /// A configured display name renders, and does not turn the mark on.
    #[test]
    #[serial_test::serial]
    fn a_configured_display_name_renders_on_every_page() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let dir = TempDir::new().unwrap();
        for (_, html) in every_page(&dir, &named()) {
            assert!(html.contains("Acme Ops"), "{html}");
            assert!(!html.contains(MARK_PATH_DATA), "{html}");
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
            assert!(html.contains(MARK_PATH_DATA), "{html}");
        }
    }

    /// The consent surface is not themeable. The decision card must render
    /// byte-identically no matter what a deployment configured, or
    /// configuration would be a channel for making the page misstate what is
    /// being signed.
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
                    None,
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

    /// This listener is reachable over a private network, not loopback, so no
    /// page on it may claim that nothing leaves the machine.
    #[test]
    fn card_pages_claim_self_hosting_and_never_loopback() {
        for html in [
            render_login_page("wallet.internal", &neutral(), LoginMode::Testnet),
            render_enroll_page("wallet.internal", &neutral()),
            render_message_page("Too many requests", "Wait and retry.", &neutral()),
            render_not_found_page(&neutral()),
        ] {
            assert!(
                html.contains(
                    "Served by your own wallet &mdash; self-hosted, no third-party service."
                ),
                "the self-hosting trust line must be present: {html}"
            );
            assert!(
                !html.contains("127.0.0.1"),
                "a non-loopback surface must not claim loopback: {html}"
            );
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
            None,
            None,
            &neutral(),
        );

        // The fixture is 2_500_000 stroops of XLM.
        assert!(html.contains("0.2500000 XLM"), "{html}");
        assert!(html.contains("2500000 stroops"), "{html}");
        let destination = DEST_G;
        assert!(
            html.contains(&format!(r#"<div class="addr">{destination}</div>"#)),
            "the destination must render whole, in the address block: {html}"
        );
    }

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
            None,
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

    /// Pending requests show the approval deadline.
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
            None,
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
            None,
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
            Some("BLOB123"),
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
            None,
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

    #[test]
    #[serial_test::serial]
    fn remote_detail_has_no_execution_window() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let dir = TempDir::new().unwrap();
        let mut view = payment_view(&dir, false, NOW_MS);
        view.created_at_unix_ms = NOW_MS;
        for lifetime_ms in [86_400_000, 600_000, 100_000] {
            view.expires_at_unix_ms = NOW_MS + lifetime_ms;
            let html = render_detail_page(
                &view,
                &test_context(),
                &"c".repeat(64),
                None,
                None,
                &neutral(),
            );
            assert!(html.contains(&format!(
                r#"data-created-ms="{NOW_MS}" data-expires-ms="{}""#,
                NOW_MS + lifetime_ms
            )));
            assert!(html.contains(". Approve by"));
            assert!(!html.contains("data-execution-minutes"));
            assert!(!html.contains("After approval, the action must run within"));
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
            None,
            None,
            &neutral(),
        );
        assert!(
            html.contains(&format!(
                "<dt>Nonce</dt><dd>{}</dd>",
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
            None,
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
    }

    /// The kind pill is total over every summary variant, and the two
    /// passkey kinds take the amber variant.
    ///
    /// The pill itself is `stellar-agent-approval-ui`'s, pinned there too;
    /// what this copy guards is that THIS surface routes every kind through
    /// it rather than growing a local fallback.
    #[test]
    #[serial_test::serial]
    fn detail_page_kind_pill_covers_every_kind() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        // A store file holds one entry per fixture, so each fixture gets its
        // own directory rather than reading back the first entry written.
        type Fixture = fn(&TempDir) -> PendingApprovalView;
        let fixtures: [(Fixture, &str, bool); 10] = [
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

    // ── Wiring pins ──────────────────────────────────────────────────────
    //
    // The renderings below are `stellar-agent-approval-ui`'s and are pinned
    // there against their own inputs. These copies guard the WIRING: that this
    // surface calls the shared renderer for the same entry rather than
    // presenting it some other way. They fail if this crate ever grows a local
    // rendering path.

    /// The conversion is `StellarAmount`'s, so the seven-decimal quantisation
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
            9_007_199_254_740_993,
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
            None,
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
            None,
            None,
            &neutral(),
        );
        assert!(html.contains("1.2500000 USDC"), "{html}");
        assert!(
            html.contains(&format!("USDC:{issuer}")),
            "the full asset identifier, issuer included, must still render: {html}"
        );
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
            None,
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
            html.contains(&format!(
                "Simulated fee (stroops, {})",
                stellar_agent_approval_ui::SIMULATED_FEE_NOTE
            )),
            "{html}"
        );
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
            None,
            None,
            &neutral(),
        );
        assert!(html.contains(r#"<div class="notice warn">"#), "{html}");
        assert!(html.contains("This request has expired"), "{html}");
        assert!(!html.contains(r#"id="approve-btn""#), "{html}");
    }

    /// The empty state carries the brand mark, which `/static/app.js` cannot
    /// build through `createElement`; it ships in the markup and is revealed
    /// exactly when the snapshot has no entries.
    #[test]
    fn inbox_empty_state_is_visible_only_when_the_island_is_empty() {
        let dir = TempDir::new().unwrap();

        let empty = render_inbox_page(&[], &neutral());
        assert!(
            empty.contains(r#"<div class="empty" id="empty-state">"#),
            "{empty}"
        );
        assert!(empty.contains("All caught up &mdash; no approvals waiting."));

        let seeded = render_inbox_page(&[payment_view(&dir, false, NOW_MS)], &neutral());
        assert!(
            seeded.contains(r#"<div class="empty" id="empty-state" hidden>"#),
            "{seeded}"
        );
    }

    fn assert_context_header(view: &PendingApprovalView) {
        let mut context = test_context();
        context.profile_name = "treasury <&\"".to_owned();
        context.chain_id = "stellar:mainnet".to_owned();
        context.endpoint_host = "https://context-rpc.example".to_owned();
        context.signer_account = Some("GSIGNER".to_owned());
        let html = render_detail_page(view, &context, &"c".repeat(64), None, None, &neutral());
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
        let html = render_detail_page(view, &context, "csrf", None, None, &neutral());
        assert!(html.contains("<dt>Signer</dt><dd>(not enrolled)</dd>"));
    }

    /// A claim page shows the envelope's source and no stored summary field.
    #[test]
    #[serial_test::serial]
    fn detail_page_renders_the_decoded_claim_source() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let dir = TempDir::new().unwrap();
        let view = claim_view(&dir);
        let html = render_detail_page(&view, &test_context(), "csrf", None, None, &neutral());
        assert!(
            html.contains(&format!("<dt>Source</dt><dd>{SOURCE_G}</dd>")),
            "{html}"
        );
        assert!(!html.contains("stored summary"), "{html}");
        let dir = TempDir::new().unwrap();
        let view = payment_view(&dir, false, NOW_MS);
        let html = render_detail_page(&view, &test_context(), "csrf", None, None, &neutral());
        assert!(
            html.contains(&format!("<dt>Source</dt><dd>{SOURCE_G}</dd>")),
            "{html}"
        );
    }

    #[test]
    #[serial_test::serial]
    fn contract_remote_consent_shows_full_destination_and_fees() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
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
        drop(store);
        let store = stellar_agent_core::approval::PendingApprovalStore::open(
            dir.path().join("contract.toml"),
        )
        .unwrap();
        let entry = store.get(&entry.approval_nonce).unwrap();
        let intent = fixtures::sac_payment_intent(entry, [0; 32], 1_000_000);
        let view = PendingApprovalView::sac_payment(
            stellar_agent_core::profile::ProtectionRequirements::derive(
                stellar_agent_core::profile::caip2::Caip2::Testnet,
                None,
            )
            .unwrap(),
            entry,
            &intent,
            None,
            entry.created_at_unix_ms,
        )
        .unwrap();
        let html = render_detail_page(&view, &test_context(), "csrf", None, None, &neutral());
        for fact in [
            "CABAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAFNSZ",
            "<dt>Simulated fee (stroops)</dt><dd>500100</dd>",
            "<dt>Inclusion fee (stroops)</dt><dd>100</dd>",
            "<dt>Resource fee (stroops)</dt><dd>500000</dd>",
            "<dt>Total fee cap (stroops)</dt><dd>1000000</dd>",
            "<dt>Fee cap origin</dt><dd>testnet_default</dd>",
        ] {
            assert!(html.contains(fact), "missing {fact}");
        }
    }

    fn trustline_view(dir: &TempDir) -> PendingApprovalView {
        let mut store = PendingApprovalStore::open(dir.path().join("trustline.toml")).unwrap();
        store
            .insert(
                fixtures::trustline_pending(
                    SOURCE_G,
                    "USDC",
                    USDC_ISSUER_G,
                    Some(123_456_789),
                    100,
                    42,
                    "1000".to_owned(),
                    DEFAULT_TTL_MS,
                ),
                NOW_MS,
            )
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
                None,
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
            None,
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
            None,
            None,
            &neutral(),
        );
        assert!(!html.contains(">Approve trustline</button>"));
    }

    /// Stores `entry` and returns its snapshot view.
    fn view_of(entry: PendingApproval) -> PendingApprovalView {
        let dir = TempDir::new().unwrap();
        let mut store = PendingApprovalStore::open(dir.path().join("default.toml")).unwrap();
        store.insert(entry, NOW_MS).unwrap();
        store.snapshot(NOW_MS).remove(0)
    }

    /// The remote detail page renders the envelope's amount and destination
    /// when the stored summary fields name another payment.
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
            None,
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
        let inbox = render_inbox_page(std::slice::from_ref(&view), &neutral());
        assert!(
            inbox.contains(r#""amount_stroops":"75000000000""#),
            "{inbox}"
        );
        assert!(!inbox.contains(OTHER_G), "{inbox}");
    }

    /// An entry whose stored digest is not its envelope's offers no approve
    /// action on the remote page.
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
        let html = render_detail_page(
            &view,
            &test_context(),
            &"c".repeat(64),
            None,
            None,
            &neutral(),
        );
        assert!(html.contains(INCONSISTENT_NOTICE), "{html}");
        assert!(html.contains("INCONSISTENT"), "{html}");
        assert!(!html.contains("approve-btn"), "{html}");
        assert!(html.contains("reject-btn"), "{html}");
        assert!(!html.contains(OTHER_G), "{html}");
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
            None,
            None,
            &neutral(),
        );
        assert!(html.contains(INCONSISTENT_NOTICE), "{html}");
        let json = stellar_agent_approval_ui::pending_json_value(&[view]);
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

    /// The remote detail page shows the full M and a base
    /// account row for a payment to M0 or M17, and no base row for a G.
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
        let key = [0xAE; 32];
        let g = format!("{}", stellar_strkey::ed25519::PublicKey(key));
        let base_row = format!("Base account</div>\n      <div class=\"addr\">{g}</div>");
        for id in [None, Some(0), Some(17)] {
            let destination = id.map_or_else(
                || g.clone(),
                |id| {
                    format!(
                        "{}",
                        stellar_strkey::ed25519::MuxedAccount { ed25519: key, id }
                    )
                },
            );
            let mut builder = stellar_agent_network::builder::ClassicOpBuilder::new(
                SOURCE_G,
                41,
                stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
                100,
            );
            builder
                .payment(
                    &destination,
                    stellar_agent_core::StellarAmount::from_stroops(2_500_000),
                    &stellar_agent_network::builder::Asset::Native,
                )
                .map(|_| ())
                .unwrap();
            let envelope = builder.build().unwrap();
            let entry = PendingApproval::new_payment_pending(
                envelope.clone(),
                envelope.as_bytes(),
                destination.clone(),
                2_500_000,
                "XLM".to_owned(),
                None,
                100,
                42,
                process_uid_for_attestation().unwrap(),
                DEFAULT_TTL_MS,
            )
            .unwrap();
            let dir = TempDir::new().unwrap();
            let mut store = PendingApprovalStore::open(dir.path().join("mux.toml")).unwrap();
            store.insert(entry, NOW_MS).unwrap();
            let view = store.snapshot(NOW_MS).into_iter().next().unwrap();
            let html = render_detail_page(
                &view,
                &test_context(),
                &"c".repeat(64),
                None,
                None,
                &neutral(),
            );
            assert!(html.contains(&destination), "{html}");
            assert_eq!(html.contains(&base_row), id.is_some(), "{destination}");
            assert_eq!(html.contains("Base account"), id.is_some(), "{destination}");
        }
    }

    const CONSENT_G: &str = "GDK5LVOV2XK5LVOV2XK5LVOV2XK5LVOV2XK5LVOV2XK5LVOV2XK5LCRG";
    const CONSENT_MMAX: &str =
        "MDK5LVOV2XK5LVOV2XK5LVOV2XK5LVOV2XK5LVOV2XK5LVOV2XK5L7777777777774ZMO";

    /// The remote detail page of a stored `entry`.
    fn remote_page(entry: PendingApproval) -> String {
        let dir = TempDir::new().unwrap();
        let mut store = PendingApprovalStore::open(dir.path().join("consent.toml")).unwrap();
        store.insert(entry, NOW_MS).unwrap();
        let view = store.snapshot(NOW_MS).remove(0);
        render_detail_page(
            &view,
            &test_context(),
            &"c".repeat(64),
            None,
            None,
            &neutral(),
        )
    }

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

    /// The remote page shows the complete G and maximum-ID M destination of
    /// a toolset grant, with a base row for M only.
    #[test]
    #[serial_test::serial]
    fn toolset_consent_shows_the_complete_destination() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let html = remote_page(gate_to(CONSENT_G));
        assert!(
            html.contains(&format!(
                "Destination</div>\n      <div class=\"addr\">{CONSENT_G}</div>"
            )),
            "{html}"
        );
        assert!(!html.contains("GDK5L...5LCRG"), "{html}");
        assert!(!html.contains("Base account"), "{html}");
        let html = remote_page(gate_to(CONSENT_MMAX));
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

    /// The remote page of a payment to the maximum-ID M shows the complete
    /// address and its base row.
    #[test]
    #[serial_test::serial]
    fn payment_consent_shows_the_complete_destination() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let html = remote_page(stellar_agent_core::approval::fixtures::payment_pending(
            SOURCE_G,
            CONSENT_MMAX,
            "XLM",
            2_500_000,
            None,
            100,
            42,
            process_uid_for_attestation().unwrap(),
            DEFAULT_TTL_MS,
        ));
        assert!(html.contains(CONSENT_MMAX), "{html}");
        assert!(
            html.contains(&format!(
                "Base account</div>\n      <div class=\"addr\">{CONSENT_G}</div>"
            )),
            "{html}"
        );
    }

    /// Control and multibyte toolset text renders escaped on the remote
    /// page beside the complete destination.
    #[test]
    #[serial_test::serial]
    fn malformed_consent_terms_render_escaped() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let dir = TempDir::new().unwrap();
        let mut store = PendingApprovalStore::open(dir.path().join("consent.toml")).unwrap();
        store.insert(gate_to(CONSENT_MMAX), NOW_MS).unwrap();
        let mut view = store.snapshot(NOW_MS).remove(0);
        if let stellar_agent_core::approval::view::ApprovalSummaryView::ToolsetFirstInvokeGate {
            toolset_name,
            ..
        } = &mut view.summary
        {
            "t<b>\u{e9}\u{202e}".clone_into(toolset_name);
        }
        let html = render_detail_page(
            &view,
            &test_context(),
            &"c".repeat(64),
            None,
            None,
            &neutral(),
        );
        assert!(html.contains("t&lt;b&gt;\u{e9}"), "{html}");
        assert!(
            !html.contains("<b>") && !html.contains('\u{202e}'),
            "{html}"
        );
        assert!(html.contains(CONSENT_MMAX), "{html}");
    }
}
