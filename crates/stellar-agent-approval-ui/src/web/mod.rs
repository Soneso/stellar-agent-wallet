//! Browser scripts and the stylesheet that this crate serves itself, so no page
//! loads a file from another origin.

/// The half of the page script that renders an approval and runs the inbox
/// page.
///
/// `stellar-agent-approval-remote` serves the same bytes at its own
/// `/static/app-shared.js`, so rows and decision results look the same on both
/// approval surfaces. A page loads it before its own script, which reads the
/// global `stellarAgentApproval` that it defines.
pub const APP_SHARED_JS: &[u8] = include_bytes!("app_shared.js");

/// The script of the revoke button.
pub(crate) const REVOKE_JS: &[u8] = include_bytes!("revoke.js");

pub(crate) const REVOKE_CSS: &[u8] = include_bytes!("revoke.css");

/// The half of the page script that belongs to this server: its poll query, CSRF
/// header and decision endpoints.
pub(crate) const APP_JS: &[u8] = include_bytes!("app.js");

/// Stores the session proof from the bootstrap page in `sessionStorage` and opens
/// the landing page.
///
/// It carries no secret, so every server that uses it serves it without a
/// session.
pub(crate) const SESSION_BOOTSTRAP_JS: &[u8] = include_bytes!("session_bootstrap.js");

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
    fn app_js_is_valid_utf8() {
        std::str::from_utf8(APP_JS).expect("app.js must be valid UTF-8");
    }

    #[test]
    fn app_shared_js_is_valid_utf8() {
        std::str::from_utf8(APP_SHARED_JS).expect("app_shared.js must be valid UTF-8");
    }

    #[test]
    fn app_js_wires_csrf_header() {
        let body = std::str::from_utf8(APP_JS).unwrap();
        assert!(body.contains("X-Stellar-Approval-CSRF"));
        assert!(body.contains("/pending.json"));
    }

    /// The page script reads the proof from the key the bootstrap page
    /// stores it under, and sends it in the header the server checks.
    #[test]
    fn app_js_reads_the_inbox_proof_key_and_sends_the_proof_header() {
        let body = std::str::from_utf8(APP_JS).unwrap();
        assert!(body.contains(&format!(
            "\"{}\"",
            crate::auth::SessionPurpose::Inbox.proof_storage_key()
        )));
        assert!(body.contains("X-Session-Proof"));
        assert!(crate::auth::SESSION_PROOF_HEADER_NAME.eq_ignore_ascii_case("X-Session-Proof"));
    }

    #[test]
    fn session_bootstrap_js_is_valid_utf8_and_reads_its_island() {
        let body = std::str::from_utf8(SESSION_BOOTSTRAP_JS).unwrap();
        assert!(body.contains("session-bootstrap-data"));
        assert!(body.contains("sessionStorage"));
        assert!(body.contains("location.replace"));
        assert!(!body.contains("innerHTML"));
    }

    /// The two files are one program split across two `<script>` elements:
    /// the shared half publishes the namespace, the page half consumes it.
    /// A rename on either side breaks every page silently in the browser.
    #[test]
    fn the_two_scripts_agree_on_the_namespace_name() {
        let shared = std::str::from_utf8(APP_SHARED_JS).unwrap();
        let app = std::str::from_utf8(APP_JS).unwrap();
        assert!(
            shared.contains("var stellarAgentApproval = (function ()"),
            "app_shared.js must publish the namespace"
        );
        assert!(
            app.contains("var shared = stellarAgentApproval;"),
            "app.js must consume the namespace"
        );
    }

    /// Every helper the page half calls has to exist on the namespace the
    /// shared half returns; a missing one is a runtime `TypeError` that only
    /// the browser sees.
    #[test]
    fn every_shared_helper_the_page_calls_is_exported() {
        let shared = std::str::from_utf8(APP_SHARED_JS).unwrap();
        let app = std::str::from_utf8(APP_JS).unwrap();
        let exports = shared
            .rsplit_once("  return {")
            .expect("app_shared.js must end with its export table")
            .1;

        let bytes: Vec<char> = app.chars().collect();
        let needle: Vec<char> = "shared.".chars().collect();
        let mut calls = 0usize;
        for start in 0..bytes.len().saturating_sub(needle.len()) {
            if bytes[start..start + needle.len()] != needle[..] {
                continue;
            }
            // Only a member access on the namespace binding itself, so the
            // literal "/static/app-shared.js" in a comment is not a match.
            if start > 0 && (bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == '-') {
                continue;
            }
            let name: String = bytes[start + needle.len()..]
                .iter()
                .take_while(|c| c.is_ascii_alphanumeric() || **c == '_')
                .collect();
            if name.is_empty() {
                continue;
            }
            calls += 1;
            assert!(
                exports.contains(&format!("{name}: {name},")),
                "app.js calls shared.{name}, which app_shared.js does not export"
            );
        }
        assert!(
            calls > 0,
            "the scan must find the namespace calls it checks"
        );
    }
}
