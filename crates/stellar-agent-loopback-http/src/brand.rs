//! The design of the wallet's operator pages and the name a deployment gives
//! them.
//!
//! The design is fixed and the identity is configurable. A deployment can set a
//! name and show the project mark, but it cannot restyle what the operator
//! consents to.
//!
//! Everything is embedded in the page. The policy of
//! [`security_headers`](crate::security_headers) refuses resources from other
//! hosts. Nothing here contains a script, an event handler or an external URL.

use crate::escape::html_escape;

/// The stylesheet the pages share, for a `<style>` element in `<head>`.
///
/// Emit it before a page's own rules, so that those can override it. It must
/// not contain `</style`.
///
/// Three rules protect the decision and must stay:
///
/// - `.addr` wraps a long address and never truncates it, so the operator can
///   compare all of it.
/// - `.reject` is an outlined red and `.approve` is solid navy, so neither
///   button passes for the other.
/// - `.result.refused` has its own look, so a refusal does not read as success.
///
/// `data-state` on an ancestor, `ok` or `error`, selects the face of
/// [`BUDDY_MARK_SVG`]. On `.status` it selects the color, and `busy` adds a
/// spinner. The spinner is a pseudo-element, so writing `textContent` does not
/// remove it.
pub const BRAND_STYLE: &str = r##"
:root {
  --field: #e8f1fb;
  --field-border: #cfe0f2;
  --line-blue: #5b8cc9;
  --ink-navy: #243b5c;
  --face-navy: #2f5382;
  --muted-blue: #7d9cc0;
  --body-blue: #54739a;
  --accent-orange: #ffb35c;
  --detail-blue-1: #9db9dc;
  --detail-blue-2: #c3d6ec;
  --ok-field: #e9f7ef;
  --ok-ink: #1e6b43;
  --ok-border: #cdebd9;
  --warn-field: #fff3e2;
  --warn-ink: #9a6014;
  --warn-border: #f3ddbc;
  --danger-field: #fdf0ec;
  --danger-ink: #a03f2d;
  --danger-border: #f5d9d0;
  --danger-outline: #f0cfc5;
  --font-ui: -apple-system, 'Segoe UI', Helvetica, Arial, sans-serif;
  --font-mono: ui-monospace, SFMono-Regular, Menlo, monospace;
}
* { margin: 0; padding: 0; box-sizing: border-box; }
body {
  font-family: var(--font-ui);
  background: var(--field);
  color: var(--ink-navy);
  -webkit-text-size-adjust: 100%;
}

/* Brand mark. One SVG carries every face; exactly one is shown. `.buddy-face`
   wraps a mark whose state is local to it rather than page-wide. */
.buddy { display: block; width: 92px; height: auto; }
.buddy-face { display: block; }
.buddy-wink, .buddy-mouth-ok, .buddy-mouth-error { display: none; }
[data-state="ok"] .buddy-eye-right { display: none; }
[data-state="ok"] .buddy-wink { display: inline; }
[data-state="ok"] .buddy-mouth { display: none; }
[data-state="ok"] .buddy-mouth-ok { display: inline; }
[data-state="error"] .buddy-mouth { display: none; }
[data-state="error"] .buddy-mouth-error { display: inline; }

/* Centred single-card page. */
.page {
  min-height: 100vh;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 40px 20px;
}
.card {
  background: #ffffff;
  border: 3px solid var(--field-border);
  border-radius: 16px;
  max-width: 420px;
  width: 100%;
  padding: 36px 40px 30px;
  text-align: center;
}
.card .buddy { margin: 0 auto 6px; }
.card h1 { font-size: 21px; font-weight: 700; margin-bottom: 10px; }
.overline {
  font-size: 12px;
  letter-spacing: 6px;
  font-weight: 600;
  color: var(--muted-blue);
}
.wordmark {
  font-size: 24px;
  font-weight: 800;
  color: var(--ink-navy);
  letter-spacing: .3px;
  margin-top: 2px;
}
.bar {
  width: 56px;
  height: 5px;
  border-radius: 3px;
  background: var(--accent-orange);
  margin: 10px auto 24px;
}
.lead {
  font-size: 14.5px;
  line-height: 1.55;
  color: var(--body-blue);
  margin-bottom: 22px;
}

/* Header bar + content column (list and detail pages). */
.topbar {
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 14px 26px;
  background: #ffffff;
  border-bottom: 3px solid var(--field-border);
}
.topbar .buddy { width: 34px; }
.tb-over {
  font-size: 9px;
  letter-spacing: 4px;
  font-weight: 600;
  color: var(--muted-blue);
  line-height: 1;
}
.tb-word { font-size: 15px; font-weight: 800; color: var(--ink-navy); line-height: 1.15; }
.tb-right { margin-left: auto; font-size: 12px; color: var(--muted-blue); }
.content { max-width: 560px; margin: 26px auto 0; padding: 0 22px 40px; }
.content h1 { font-size: 20px; font-weight: 700; margin-bottom: 4px; }
.sub { font-size: 13px; color: var(--body-blue); margin-bottom: 20px; }
.back {
  font-size: 12.5px;
  color: var(--body-blue);
  text-decoration: none;
  display: inline-block;
  margin-bottom: 14px;
}

/* Status pill. The busy spinner is a pseudo-element so a textContent write
   on the pill cannot remove it. */
.status {
  border-radius: 10px;
  padding: 13px 16px;
  font-size: 14px;
  font-weight: 600;
  background: var(--field);
  color: var(--face-navy);
  border: 1.5px solid var(--field-border);
}
.status[data-state="ok"] {
  background: var(--ok-field);
  color: var(--ok-ink);
  border-color: var(--ok-border);
}
.status[data-state="error"] {
  background: var(--danger-field);
  color: var(--danger-ink);
  border-color: var(--danger-border);
}
.status[data-state="busy"]::before {
  content: "";
  display: inline-block;
  width: 13px;
  height: 13px;
  border: 2.5px solid var(--field-border);
  border-top-color: var(--line-blue);
  border-radius: 50%;
  margin-right: 8px;
  vertical-align: -2px;
  animation: brand-spin 1s linear infinite;
}
@keyframes brand-spin { to { transform: rotate(360deg); } }
@media (prefers-reduced-motion: reduce) {
  .status[data-state="busy"]::before { animation: none; }
}

/* Approval-kind pill. */
.kind {
  display: inline-block;
  font-size: 10.5px;
  font-weight: 700;
  letter-spacing: .6px;
  padding: 4px 10px;
  border-radius: 999px;
  background: var(--field);
  color: var(--face-navy);
  white-space: nowrap;
}
.kind.warn { background: var(--warn-field); color: var(--warn-ink); }

/* Address block: wraps, never truncates. */
.addr {
  font-family: var(--font-mono);
  font-size: 13px;
  color: var(--face-navy);
  background: var(--field);
  border-radius: 8px;
  padding: 10px 12px;
  word-break: break-all;
  line-height: 1.5;
}
.addr-label {
  margin: 14px 0 4px;
  font-size: 11px;
  font-weight: 700;
  letter-spacing: .8px;
  text-transform: uppercase;
  color: var(--muted-blue);
}

/* Label/value grid for the remaining approval fields. */
.facts {
  display: grid;
  grid-template-columns: auto 1fr;
  gap: 6px 18px;
  margin-top: 16px;
  font-size: 12.5px;
}
.facts dt { color: var(--muted-blue); font-weight: 600; }
.facts dd {
  color: var(--face-navy);
  font-family: var(--font-mono);
  font-size: 12px;
  word-break: break-all;
}

/* Decision buttons. Reject is outlined red, never the branded primary. */
.actions { display: flex; gap: 12px; margin-top: 20px; }
.btn {
  flex: 1;
  border-radius: 10px;
  padding: 13px 0;
  font-size: 15px;
  font-weight: 700;
  border: none;
  cursor: pointer;
  font-family: inherit;
}
.btn.approve { background: var(--ink-navy); color: #ffffff; }
.btn:disabled { opacity: 0.5; cursor: not-allowed; }
.btn.reject {
  background: #ffffff;
  color: var(--danger-ink);
  border: 2px solid var(--danger-outline);
}

/* Supporting text. */
.help { font-size: 12.5px; line-height: 1.55; color: var(--muted-blue); margin-top: 20px; }
.help code, code.chip {
  background: var(--field);
  border-radius: 5px;
  padding: 2px 7px;
  font-size: 11.5px;
  color: var(--face-navy);
  font-family: var(--font-mono);
}
.foot {
  font-size: 11.5px;
  color: var(--muted-blue);
  margin-top: 22px;
  padding-top: 16px;
  border-top: 1px solid var(--field);
}
.caution { margin-top: 14px; font-size: 11.5px; color: var(--muted-blue); text-align: center; }
.notice {
  border-radius: 10px;
  padding: 11px 14px;
  font-size: 13px;
  background: var(--field);
  color: var(--face-navy);
  border: 1.5px solid var(--field-border);
  margin-bottom: 14px;
}
.notice.warn {
  background: var(--warn-field);
  color: var(--warn-ink);
  border-color: var(--warn-border);
}
.warning {
  border-radius: 10px;
  padding: 11px 14px;
  font-size: 13px;
  font-weight: 600;
  background: var(--danger-field);
  color: var(--danger-ink);
  border: 1.5px solid var(--danger-border);
  margin: 12px 0;
}

/* Rule-proposal definition block (context callout, signer and policy tables). */
.ruledef { margin-top: 16px; font-size: 13px; color: var(--face-navy); }
.ruledef h3 {
  font-size: 11px;
  font-weight: 700;
  letter-spacing: .8px;
  text-transform: uppercase;
  color: var(--muted-blue);
  margin: 16px 0 6px;
}
.ruledef p { margin: 6px 0; line-height: 1.5; }
.ruledef table {
  width: 100%;
  border-collapse: collapse;
  font-family: var(--font-mono);
  font-size: 11px;
}
.ruledef th {
  text-align: left;
  font-weight: 600;
  color: var(--muted-blue);
  border-bottom: 1px solid var(--field-border);
  padding: 4px 6px;
}
.ruledef td {
  padding: 4px 6px;
  border-bottom: 1px solid var(--field);
  word-break: break-all;
  vertical-align: top;
}

/* A decision the server refused: nothing was signed, and the panel says so in
   its own treatment rather than as a status line that could read as success. */
.result.refused {
  border-radius: 10px;
  padding: 11px 14px;
  font-weight: 600;
  background: var(--danger-field);
  color: var(--danger-ink);
  border: 1.5px solid var(--danger-border);
}

/* Copyable output block (attestation blob, enrollment command). */
.output {
  width: 100%;
  font-family: var(--font-mono);
  font-size: 12px;
  color: var(--face-navy);
  background: var(--field);
  border: 1.5px solid var(--field-border);
  border-radius: 8px;
  padding: 8px 10px;
  resize: vertical;
}
"##;

/// The project mark as inline SVG.
///
/// It holds every face, and [`BRAND_STYLE`] shows one of them; without that
/// stylesheet all of them show. The neutral geometry is copied from
/// `docs/assets/mark.svg`.
///
/// Screen readers skip it, so text beside it must carry the state.
pub const BUDDY_MARK_SVG: &str = r##"<svg class="buddy" viewBox="0 0 120 138" aria-hidden="true" focusable="false"><line x1="60" y1="14" x2="60" y2="30" stroke="#5b8cc9" stroke-width="7" stroke-linecap="round"/><circle cx="60" cy="10" r="9" fill="#ffb35c"/><rect x="12" y="30" width="96" height="78" rx="24" fill="#ffffff" stroke="#5b8cc9" stroke-width="7"/><circle cx="44" cy="64" r="9" fill="#2f5382"/><circle class="buddy-eye-right" cx="76" cy="64" r="9" fill="#2f5382"/><ellipse class="buddy-wink" cx="76" cy="64" rx="9" ry="0.8" fill="#2f5382"/><path class="buddy-mouth" d="M40 84 Q60 100 80 84" fill="none" stroke="#2f5382" stroke-width="7" stroke-linecap="round"/><path class="buddy-mouth-ok" d="M40 84 Q60 99 80 82" fill="none" stroke="#2f5382" stroke-width="7" stroke-linecap="round"/><path class="buddy-mouth-error" d="M42 90 Q60 80 78 90" fill="none" stroke="#2f5382" stroke-width="7" stroke-linecap="round"/></svg>"##;

/// The trust line of a page on a loopback listener.
///
/// It names the interface, not an address, because a listener may be bound to
/// `::1` as well as to `127.0.0.1`.
pub const TRUST_LINE_LOOPBACK: &str = r#"      <div class="foot">Served locally by your wallet on this machine's loopback interface &mdash; nothing on this page leaves your machine.</div>"#;

/// The trust line of a page served over a network, where the claim that nothing
/// leaves the machine would be false.
pub const TRUST_LINE_SELF_HOSTED: &str = r#"      <div class="foot">Served by your own wallet &mdash; self-hosted, no third-party service.</div>"#;

/// Longest display name in characters. [`PageIdentity::new`] cuts a longer one,
/// so that a configured name cannot push the page's headings out of view.
pub const MAX_DISPLAY_NAME_CHARS: usize = 64;

/// The name and mark a deployment gives its pages.
///
/// The default shows neither. Third parties run this wallet, and their pages
/// must not claim to be the project's.
///
/// It fills only the title, the card header and the header bar, and it takes a
/// name and a flag, never markup, styles or a URL. Someone who can only write
/// the configuration therefore cannot change how a page shows the transaction.
///
/// The name is stored raw and escaped each time it is rendered. Callers pass it
/// unescaped.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PageIdentity {
    /// Never empty and at most [`MAX_DISPLAY_NAME_CHARS`] long.
    display_name: Option<String>,
    show_project_mark: bool,
}

impl PageIdentity {
    /// The identity without a name or mark.
    #[must_use]
    pub const fn neutral() -> Self {
        Self {
            display_name: None,
            show_project_mark: false,
        }
    }

    /// Creates an identity from configured values.
    ///
    /// The name is trimmed and cut to [`MAX_DISPLAY_NAME_CHARS`]. A blank name
    /// counts as none and never falls back to a built-in one.
    #[must_use]
    pub fn new(display_name: Option<&str>, show_project_mark: bool) -> Self {
        let display_name = display_name
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map(|name| name.chars().take(MAX_DISPLAY_NAME_CHARS).collect());
        Self {
            display_name,
            show_project_mark,
        }
    }

    /// Returns the escaped content of a `<title>` element: `page`, then the name
    /// when there is one.
    #[must_use]
    pub fn page_title(&self, page: &str) -> String {
        match &self.display_name {
            Some(name) => format!("{} \u{2014} {}", html_escape(page), html_escape(name)),
            None => html_escape(page),
        }
    }

    /// Returns what a page's `.card` element starts with: the mark and the name when
    /// configured, then the accent bar.
    #[must_use]
    pub fn card_header_html(&self) -> String {
        let mut out = String::new();
        if self.show_project_mark {
            out.push_str("      ");
            out.push_str(BUDDY_MARK_SVG);
            out.push('\n');
        }
        if let Some(name) = &self.display_name {
            out.push_str(&format!(
                "      <div class=\"wordmark\">{}</div>\n",
                html_escape(name)
            ));
        }
        out.push_str(r#"      <div class="bar"></div>"#);
        out
    }

    /// Returns the header bar, with `right_label` escaped at its right end.
    #[must_use]
    pub fn topbar_html(&self, right_label: &str) -> String {
        let mut identity = String::new();
        if self.show_project_mark {
            identity.push_str("    ");
            identity.push_str(BUDDY_MARK_SVG);
            identity.push('\n');
        }
        if let Some(name) = &self.display_name {
            identity.push_str(&format!(
                "    <div><div class=\"tb-word\">{}</div></div>\n",
                html_escape(name)
            ));
        }
        format!(
            "  <header class=\"topbar\">\n{identity}    <div class=\"tb-right\">{right}</div>\n  </header>",
            right = html_escape(right_label)
        )
    }

    /// Returns the mark with its `ok` face for an empty inbox, or an empty string
    /// when the mark is off.
    #[must_use]
    pub fn empty_state_mark_html(&self) -> String {
        if self.show_project_mark {
            format!(r#"<span class="buddy-face" data-state="ok">{BUDDY_MARK_SVG}</span>"#)
        } else {
            String::new()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_buttons_look_unavailable() {
        assert!(BRAND_STYLE.contains(".btn:disabled { opacity: 0.5; cursor: not-allowed; }"));
    }

    /// The CSP forbids every remote origin; a token referencing one would
    /// render as a silently missing asset rather than a load error.
    #[test]
    fn brand_assets_reference_no_external_origin() {
        for asset in [BRAND_STYLE, BUDDY_MARK_SVG] {
            assert!(!asset.contains("http://"), "external origin in brand asset");
            assert!(
                !asset.contains("https://"),
                "external origin in brand asset"
            );
            assert!(!asset.contains("//fonts."), "webfont host in brand asset");
            assert!(!asset.contains("url("), "external resource in brand asset");
        }
    }

    /// Neither constant may introduce executable content: `script-src 'self'`
    /// blocks inline script, and an event-handler attribute is inline script.
    #[test]
    fn brand_assets_carry_no_executable_content() {
        for asset in [BRAND_STYLE, BUDDY_MARK_SVG] {
            let lower = asset.to_lowercase();
            assert!(!lower.contains("<script"), "script tag in brand asset");
            assert!(!lower.contains("javascript:"), "js URL in brand asset");
            assert!(!lower.contains("onclick="), "event handler in brand asset");
            assert!(!lower.contains("onload="), "event handler in brand asset");
        }
    }

    /// The style closes the `<style>` element it is embedded in only at the
    /// element's own closing tag.
    #[test]
    fn brand_style_cannot_close_its_style_element() {
        assert!(!BRAND_STYLE.to_lowercase().contains("</style"));
    }

    #[test]
    fn brand_style_defines_the_palette_tokens() {
        for token in [
            "--field: #e8f1fb",
            "--field-border: #cfe0f2",
            "--line-blue: #5b8cc9",
            "--ink-navy: #243b5c",
            "--face-navy: #2f5382",
            "--muted-blue: #7d9cc0",
            "--body-blue: #54739a",
            "--accent-orange: #ffb35c",
        ] {
            assert!(BRAND_STYLE.contains(token), "missing token: {token}");
        }
    }

    /// Every class the mark's variants rely on must have a switch rule, or a
    /// state would render two faces at once.
    #[test]
    fn brand_style_switches_every_mark_variant() {
        for class in [
            "buddy-eye-right",
            "buddy-wink",
            "buddy-mouth-ok",
            "buddy-mouth-error",
        ] {
            assert!(
                BUDDY_MARK_SVG.contains(class),
                "mark is missing variant class: {class}"
            );
            assert!(
                BRAND_STYLE.contains(class),
                "style has no rule for variant class: {class}"
            );
        }
        assert!(BRAND_STYLE.contains(r#"[data-state="ok"]"#));
        assert!(BRAND_STYLE.contains(r#"[data-state="error"]"#));
    }

    /// The mark keeps the canonical asset's geometry (`docs/assets/mark.svg`).
    #[test]
    fn brand_mark_matches_the_canonical_geometry() {
        assert!(BUDDY_MARK_SVG.contains(r##"viewBox="0 0 120 138""##));
        assert!(
            BUDDY_MARK_SVG
                .contains(r##"<rect x="12" y="30" width="96" height="78" rx="24" fill="#ffffff""##)
        );
        assert!(BUDDY_MARK_SVG.contains(r##"d="M40 84 Q60 100 80 84""##));
        assert!(BUDDY_MARK_SVG.contains(r##"stroke-width="7""##));
    }

    /// The spinner is a pseudo-element; a page writing the pill through
    /// `textContent` must not be able to erase it.
    #[test]
    fn brand_style_spinner_is_a_pseudo_element() {
        assert!(BRAND_STYLE.contains(r#".status[data-state="busy"]::before"#));
        assert!(BRAND_STYLE.contains("prefers-reduced-motion"));
    }

    // ── PageIdentity ────────────────────────────────────────────────────────

    /// The default is neutral, so a deployment that configures nothing serves
    /// no name and no mark.
    #[test]
    fn default_identity_is_neutral() {
        let default = PageIdentity::default();
        assert_eq!(default, PageIdentity::neutral());
        assert_eq!(default.display_name, None);
        assert!(!default.show_project_mark);
    }

    #[test]
    fn a_neutral_identity_renders_no_name_and_no_mark() {
        let id = PageIdentity::neutral();
        assert_eq!(id.page_title("Approvals"), "Approvals");
        assert_eq!(id.card_header_html(), r#"      <div class="bar"></div>"#);
        assert!(!id.card_header_html().contains("wordmark"));
        assert!(!id.card_header_html().contains("<svg"));
        assert!(!id.topbar_html("Approvals").contains("tb-word"));
        assert!(!id.topbar_html("Approvals").contains("<svg"));
        assert!(id.empty_state_mark_html().is_empty());
    }

    #[test]
    fn a_configured_name_renders_in_the_title_card_and_topbar() {
        let id = PageIdentity::new(Some("Acme Ops"), false);
        assert_eq!(id.display_name.as_deref(), Some("Acme Ops"));
        assert_eq!(id.page_title("Approvals"), "Approvals \u{2014} Acme Ops");
        assert!(
            id.card_header_html()
                .contains(r#"<div class="wordmark">Acme Ops</div>"#)
        );
        assert!(
            id.topbar_html("Approvals")
                .contains(r#"<div class="tb-word">Acme Ops</div>"#)
        );
        // A name alone must not pull in the mark.
        assert!(!id.card_header_html().contains("<svg"));
    }

    #[test]
    fn the_mark_renders_only_when_enabled() {
        let with_mark = PageIdentity::new(None, true);
        assert!(with_mark.show_project_mark);
        assert!(with_mark.card_header_html().contains(BUDDY_MARK_SVG));
        assert!(with_mark.topbar_html("Approvals").contains(BUDDY_MARK_SVG));
        assert!(
            with_mark
                .empty_state_mark_html()
                .contains(r#"data-state="ok""#)
        );
        // The mark alone must not invent a name.
        assert!(!with_mark.card_header_html().contains("wordmark"));
        assert_eq!(with_mark.page_title("Approvals"), "Approvals");
    }

    /// An absent, empty, or whitespace-only name means no name; it never falls
    /// back to a built-in one.
    #[test]
    fn an_empty_name_is_no_name() {
        for candidate in [None, Some(""), Some("   "), Some("\t\n")] {
            let id = PageIdentity::new(candidate, false);
            assert_eq!(id.display_name, None, "candidate: {candidate:?}");
            assert_eq!(id.page_title("Approvals"), "Approvals");
        }
    }

    #[test]
    fn a_name_is_trimmed_and_truncated_to_the_bound() {
        assert_eq!(
            PageIdentity::new(Some("  Acme Ops  "), false)
                .display_name
                .as_deref(),
            Some("Acme Ops")
        );
        let long = "n".repeat(MAX_DISPLAY_NAME_CHARS + 40);
        let id = PageIdentity::new(Some(&long), false);
        assert_eq!(
            id.display_name.as_deref().map(str::len),
            Some(MAX_DISPLAY_NAME_CHARS)
        );
    }

    /// Truncation counts characters, so a multi-byte name cannot be cut
    /// mid-code-point.
    #[test]
    fn truncation_is_character_wise() {
        let long = "\u{4E2D}".repeat(MAX_DISPLAY_NAME_CHARS + 10);
        let id = PageIdentity::new(Some(&long), false);
        assert_eq!(
            id.display_name.as_deref().map(|n| n.chars().count()),
            Some(MAX_DISPLAY_NAME_CHARS)
        );
    }

    /// Every rendered surface routes the name through the escaper, so a name
    /// carrying markup renders as inert text.
    #[test]
    fn a_markup_payload_in_the_name_renders_inert() {
        let id = PageIdentity::new(Some(r#"<img src=x onerror="alert(1)">"#), true);
        for rendered in [
            id.page_title("Approvals"),
            id.card_header_html(),
            id.topbar_html("Approvals"),
        ] {
            assert!(
                !rendered.contains("<img"),
                "unescaped tag reached the page: {rendered}"
            );
            assert!(
                !rendered.contains("onerror=\""),
                "unescaped event handler reached the page: {rendered}"
            );
            assert!(
                rendered.contains("&lt;img src=x onerror=&quot;alert(1)&quot;&gt;"),
                "the payload must render as escaped text: {rendered}"
            );
        }
    }

    /// A bidirectional override in the name cannot reverse the rendering of
    /// the page furniture that follows it.
    #[test]
    fn a_bidi_override_in_the_name_is_neutralised() {
        let id = PageIdentity::new(Some("Acme\u{202E}Ops"), false);
        assert!(id.card_header_html().contains("Acme\u{FFFD}Ops"));
        assert!(!id.card_header_html().contains('\u{202E}'));
    }

    /// The right-hand caption is dynamic text on the same bar; it escapes
    /// through the same path.
    #[test]
    fn the_topbar_right_label_is_escaped() {
        let bar = PageIdentity::neutral().topbar_html("<b>x</b>");
        assert!(bar.contains("&lt;b&gt;x&lt;/b&gt;"));
        assert!(!bar.contains("<b>"));
    }
}
