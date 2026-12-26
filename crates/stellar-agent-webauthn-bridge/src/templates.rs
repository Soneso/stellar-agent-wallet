//! The two ceremony pages.
//!
//! Values reach a page's script only through [`json_data_island`], in a
//! `<script type="application/json">` element that no browser executes. The markup
//! contains only fixed text and what [`PageIdentity`] has escaped.
//!
//! Each page starts in the state `busy`, and `/static/glue.js` sets `ok` or
//! `error`.
//!
//! [`TRUST_LINE_LOOPBACK`] is true here because
//! [`crate::start_bridge_with_pubkey_lookup`] binds only loopback addresses.

use stellar_agent_loopback_http::brand::{BRAND_STYLE, PageIdentity, TRUST_LINE_LOOPBACK};
use stellar_agent_loopback_http::escape::json_data_island;

const REGISTER_STYLE: &str = r#"
.confirmation-code {
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 26px;
  font-weight: 700;
  letter-spacing: 2px;
  color: var(--ink-navy);
  margin: 14px 0 0;
}
"#;

/// Renders the registration page.
///
/// - `user_handle_b64` and `challenge_b64url` are unpadded base64url.
/// - `rp_id` is a domain such as `localhost`; browsers refuse an IP address.
///
/// After the bridge accepts the response, the page shows a confirmation code of
/// the passkey it created. The operator types it at the terminal, which refuses a
/// code that does not match the recorded passkey.
#[must_use]
pub(crate) fn render_register_page(
    nonce: &str,
    csrf_hex: &str,
    rp_id: &str,
    user_handle_b64: &str,
    challenge_b64url: &str,
    identity: &PageIdentity,
) -> String {
    let title = identity.page_title("Register a passkey");
    let card_header = identity.card_header_html();
    let data_island = json_data_island(&serde_json::json!({
        "flow": "register",
        "nonce": nonce,
        "csrfToken": csrf_hex,
        "rpId": rp_id,
        "userHandle": user_handle_b64,
        "challenge": challenge_b64url,
    }));

    format!(
        r#"<!DOCTYPE html>
<html lang="en" data-state="busy">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{title}</title>
  <style>{BRAND_STYLE}{REGISTER_STYLE}</style>
</head>
<body>
  <main class="page">
    <div class="card">
{card_header}
      <h1>Register a passkey</h1>
      <p class="lead">Your wallet asked to add a new passkey for approving
         transactions. Your browser will prompt you next. Confirm with
         Touch&nbsp;ID, Windows&nbsp;Hello, or your security key, then type
         the code this page shows at the terminal that started the
         registration.</p>
      <div class="status" id="status" data-state="busy">Initialising&hellip;</div>
      <p class="confirmation-code" id="confirmation-code" hidden></p>
      <p class="help">Nothing is registered until the terminal accepts the code.
         Nothing happening? The prompt may be behind this window.
         If this page reports an error, the link has expired &mdash; close this
         tab and run <code>stellar-agent credentials add-passkey</code> again.</p>
{TRUST_LINE_LOOPBACK}
    </div>
  </main>
  <script type="application/json" id="webauthn-options">{data_island}</script>
  <script src="/static/webauthn.js"></script>
  <script src="/static/glue.js"></script>
</body>
</html>"#
    )
}

/// Renders the approval page.
///
/// - `auth_digest_hex` is the 32-byte digest to approve. It is the WebAuthn
///   challenge, which the client data contains. The passkey signs the authenticator
///   data followed by the SHA-256 hash of the client data.
/// - `credential_id_b64` is unpadded base64url; the browser offers only this
///   passkey.
/// - `rp_id` is the domain the passkey was registered for. Another value would
///   not find the passkey.
#[must_use]
pub(crate) fn render_approve_page(
    nonce: &str,
    csrf_hex: &str,
    auth_digest_hex: &str,
    credential_id_b64: &str,
    rp_id: &str,
    identity: &PageIdentity,
) -> String {
    let title = identity.page_title("Approve a transaction");
    let card_header = identity.card_header_html();
    let data_island = json_data_island(&serde_json::json!({
        "flow": "approve",
        "nonce": nonce,
        "csrfToken": csrf_hex,
        "authDigest": auth_digest_hex,
        "credentialId": credential_id_b64,
        "rpId": rp_id,
    }));

    format!(
        r#"<!DOCTYPE html>
<html lang="en" data-state="busy">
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
      <h1>Approve a transaction</h1>
      <p class="lead">Your wallet is asking you to authorise a pending
         transaction. Review the details in your terminal, then confirm here
         with your passkey.</p>
      <div class="status" id="status" data-state="busy">Initialising&hellip;</div>
      <p class="help">Only approve if you initiated this. If you did not, close
         this tab &mdash; nothing is signed without your passkey.</p>
{TRUST_LINE_LOOPBACK}
    </div>
  </main>
  <script type="application/json" id="webauthn-options">{data_island}</script>
  <script src="/static/webauthn.js"></script>
  <script src="/static/glue.js"></script>
</body>
</html>"#
    )
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only"
    )]
    use super::*;

    /// Extract the JSON text of the `webauthn-options` data island from a
    /// rendered page.
    fn data_island(html: &str) -> &str {
        let open = r#"<script type="application/json" id="webauthn-options">"#;
        let start = html.find(open).expect("data island opening tag") + open.len();
        let rest = &html[start..];
        let end = rest.find("</script>").expect("data island closing tag");
        &rest[..end]
    }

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
    /// either page.
    const MARK_PATH_DATA: &str = r##"d="M40 84 Q60 100 80 84""##;

    /// Parse a rendered page's data island back into a JSON value.
    fn parse_island(html: &str) -> serde_json::Value {
        serde_json::from_str(data_island(html)).expect("data island must be valid JSON")
    }

    #[test]
    fn render_register_page_data_island_is_valid_json() {
        let html = render_register_page(
            "abc123nonce",
            &"d".repeat(64),
            "localhost",
            "dXNlcmhhbmRsZQ",
            "Y2hhbGxlbmdl",
            &neutral(),
        );
        let parsed = parse_island(&html);
        assert_eq!(parsed["flow"], "register");
        assert_eq!(parsed["nonce"], "abc123nonce");
        assert_eq!(parsed["rpId"], "localhost");
        assert_eq!(parsed["userHandle"], "dXNlcmhhbmRsZQ");
        assert_eq!(parsed["challenge"], "Y2hhbGxlbmdl");
    }

    #[test]
    fn render_approve_page_data_island_is_valid_json() {
        let html = render_approve_page(
            "nonce42",
            &"c".repeat(64),
            &"aabbccdd".repeat(8),
            "credid_b64",
            "localhost",
            &neutral(),
        );
        let parsed = parse_island(&html);
        assert_eq!(parsed["flow"], "approve");
        assert_eq!(parsed["nonce"], "nonce42");
        assert_eq!(parsed["authDigest"], "aabbccdd".repeat(8));
        assert_eq!(parsed["credentialId"], "credid_b64");
        assert_eq!(parsed["rpId"], "localhost");
    }

    #[test]
    fn render_register_page_neutralises_angle_brackets_in_value() {
        // A value containing `<`/`>` must not appear literally (which could form
        // `</script>`); it is JSON-unicode-escaped, and the island still parses
        // back to the original value.
        let html = render_register_page(
            "n",
            &"c".repeat(64),
            "a<b>c",
            "dXNlcmhhbmRsZQ",
            "Y2hhbGxlbmdl",
            &neutral(),
        );
        assert!(
            !html.contains("a<b>c"),
            "raw angle brackets must not appear in the page"
        );
        assert!(html.contains("a\\u003cb\\u003ec"));
        assert_eq!(parse_island(&html)["rpId"], "a<b>c");
    }

    #[test]
    fn render_register_page_contains_script_src() {
        let html = render_register_page(
            "n",
            &"c".repeat(64),
            "localhost",
            "dXNlcmhhbmRsZQ",
            "Y2hhbGxlbmdl",
            &neutral(),
        );
        assert!(
            html.contains(r#"src="/static/webauthn.js""#),
            "page must include the webauthn.js bundle script tag"
        );
        assert!(
            html.contains(r#"src="/static/glue.js""#),
            "page must include the glue.js script tag (wallet glue)"
        );
    }

    #[test]
    fn render_approve_page_contains_script_src() {
        let html = render_approve_page(
            "n",
            &"c".repeat(64),
            &"a".repeat(64),
            "cid",
            "localhost",
            &neutral(),
        );
        assert!(
            html.contains(r#"src="/static/webauthn.js""#),
            "page must include the webauthn.js bundle script tag"
        );
        assert!(
            html.contains(r#"src="/static/glue.js""#),
            "page must include the glue.js script tag (wallet glue)"
        );
    }

    #[test]
    fn render_register_page_contains_json_data_island_tag() {
        let html = render_register_page(
            "n",
            &"c".repeat(64),
            "localhost",
            "dXNlcmhhbmRsZQ",
            "Y2hhbGxlbmdl",
            &neutral(),
        );
        assert!(
            html.contains(r#"type="application/json" id="webauthn-options""#),
            "page must include the JSON data-island script tag"
        );
    }

    // ── Design surface and per-deployment identity ──────────────────────────

    fn both_pages_with(identity: &PageIdentity) -> [String; 2] {
        [
            render_register_page(
                "n",
                &"c".repeat(64),
                "localhost",
                "dXNlcmhhbmRsZQ",
                "Y2hhbGxlbmdl",
                identity,
            ),
            render_approve_page(
                "n",
                &"c".repeat(64),
                &"a".repeat(64),
                "cid",
                "localhost",
                identity,
            ),
        ]
    }

    fn both_pages() -> [String; 2] {
        both_pages_with(&neutral())
    }

    /// A duplicated stylesheet would silently double every rule; a missing one
    /// would render the page unstyled. The design is the same on every
    /// deployment, so it holds under each identity.
    #[test]
    fn both_pages_embed_the_brand_style_exactly_once() {
        for identity in [neutral(), named(), marked()] {
            for html in both_pages_with(&identity) {
                assert_eq!(
                    html.matches(BRAND_STYLE).count(),
                    1,
                    "the brand style must appear exactly once per page"
                );
            }
        }
    }

    /// An unconfigured deployment serves no project identity.
    #[test]
    fn an_unconfigured_deployment_serves_no_mark_and_no_wordmark() {
        for html in both_pages_with(&neutral()) {
            assert!(!html.contains(MARK_PATH_DATA), "{html}");
            assert!(!html.contains(">STELLAR<"), "{html}");
            assert!(!html.contains("Agent Wallet"), "{html}");
        }
    }

    /// A configured display name renders; a name carrying markup is inert.
    #[test]
    fn a_configured_display_name_renders_escaped() {
        for html in both_pages_with(&named()) {
            assert!(html.contains("Acme Ops"), "{html}");
            assert!(!html.contains(MARK_PATH_DATA), "{html}");
        }
        let hostile = PageIdentity::new(Some("</title><script>alert(1)</script>"), false);
        for html in both_pages_with(&hostile) {
            assert!(!html.contains("<script>alert(1)</script>"), "{html}");
            assert!(
                html.contains("&lt;/title&gt;&lt;script&gt;alert(1)&lt;/script&gt;"),
                "{html}"
            );
        }
    }

    /// The mark renders when the deployment asks for it.
    #[test]
    fn the_project_mark_renders_when_enabled() {
        for html in both_pages_with(&marked()) {
            assert!(html.contains(MARK_PATH_DATA), "{html}");
        }
    }

    /// `img-src 'self'` blocks every remote origin, so a page referencing one
    /// would render a hole rather than fail loudly.
    #[test]
    fn both_pages_reference_no_external_origin() {
        for html in both_pages() {
            assert!(!html.contains("http://"));
            assert!(!html.contains("https://"));
        }
    }

    /// The face and the pill are driven from one state value; the server hands
    /// the page the `busy` state the ceremony starts in.
    #[test]
    fn both_pages_start_in_the_busy_state() {
        for html in both_pages() {
            assert!(html.contains(r#"<html lang="en" data-state="busy">"#));
            assert!(html.contains(r#"<div class="status" id="status" data-state="busy">"#));
        }
    }

    #[test]
    fn register_page_names_the_command_that_mints_a_fresh_link() {
        let html = render_register_page(
            "n",
            &"c".repeat(64),
            "localhost",
            "dXNlcmhhbmRsZQ",
            "Y2hhbGxlbmdl",
            &neutral(),
        );
        assert!(html.contains("<code>stellar-agent credentials add-passkey</code>"));
    }

    /// The registration page holds a hidden element for the confirmation code
    /// and says that nothing is registered before the terminal accepts it.
    #[test]
    fn register_page_asks_for_the_code_at_the_terminal() {
        let html = render_register_page(
            "n",
            &"c".repeat(64),
            "localhost",
            "dXNlcmhhbmRsZQ",
            "Y2hhbGxlbmdl",
            &neutral(),
        );
        assert!(
            html.contains(r#"<p class="confirmation-code" id="confirmation-code" hidden></p>"#)
        );
        assert!(html.contains("Nothing is registered until the terminal accepts the code."));
        let lead: String = html.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(lead.contains(
            "then type the code this page shows at the terminal that started the registration."
        ));
        assert!(html.contains(REGISTER_STYLE));
    }

    #[test]
    fn approve_page_warns_against_approving_an_uninitiated_request() {
        let html = render_approve_page(
            "n",
            &"c".repeat(64),
            &"a".repeat(64),
            "cid",
            "localhost",
            &neutral(),
        );
        assert!(html.contains("Only approve if you initiated this"));
        assert!(html.contains("nothing is signed without your passkey"));
    }

    /// The bridge is loopback-bound; the trust line states the interface, not
    /// one literal address, because the bind guard admits `::1` too.
    #[test]
    fn both_pages_carry_the_loopback_trust_line() {
        for html in both_pages() {
            assert!(html.contains(TRUST_LINE_LOOPBACK));
            assert!(
                !html.contains("127.0.0.1"),
                "the trust line must not name an address the guard does not require"
            );
        }
    }
}
