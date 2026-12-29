//! Assertions that an error does not repeat the value that the wallet rejected.
//!
//! A test passes a marker of this module as wrong input and checks the error for
//! it.

use crate::log_capture::RedactionStrictSubscriber;

/// Both status and MPP lookups require the same transaction hash format.
pub const TRANSACTION_HASH_INVALID: &str =
    "the transaction hash must be 64 lowercase hex characters";

/// A signed policy awaiting installation needs the binding command.
pub const PROTECTIONS_UNBOUND: &str = "policy.protections_unbound: this rules file is not bound to this installation yet. \
     \"stellar-agent profile enable-protections --profile NAME --secret-env OWNER_SEED\" \
     binds and signs it";

/// Both trustline surfaces distinguish a forbidden opening from a removal by issuer.
pub const USDT_REFUSAL: &str = "USDT-on-Stellar-lookalike-risk: the wallet opens no USDT trustline, \
    whatever the issuer; to remove one, name it as CODE:ISSUER.";

/// The ledger gives the same result for a low limit and removal of an absent line.
pub const INVALID_TRUSTLINE_LIMIT: &str = "the trustline limit is below the balance plus open buy \
    offers, or there is no trustline to remove; to remove one, first move the whole balance away and \
    cancel the offers";

/// Returns a valid secret seed (`S...`), to pass where the wallet expects a
/// public value. An operator can paste a seed there by mistake.
#[cfg(feature = "test-helpers")]
#[must_use]
pub fn seed_marker() -> String {
    stellar_strkey::ed25519::PrivateKey([7; 32])
        .as_unredacted()
        .to_string()
        .as_str()
        .to_owned()
}

/// A credential to put into a URL, a TOML line, or a file name.
pub const CREDENTIAL_MARKER: &str = "CREDMARKER7";

/// Asserts that neither `error` nor an error in its source chain contains
/// `marker`, in its `Display` or `Debug` text.
///
/// # Panics
///
/// Panics with the kind of text and the depth in the chain, without the text.
pub fn assert_no_marker(error: &(dyn std::error::Error + 'static), marker: &str) {
    let mut current = Some(error);
    let mut depth = 0_usize;
    while let Some(error) = current {
        assert!(
            !error.to_string().contains(marker),
            "the Display of the error at depth {depth} contains the rejected value"
        );
        assert!(
            !format!("{error:?}").contains(marker),
            "the Debug of the error at depth {depth} contains the rejected value"
        );
        current = error.source();
        depth += 1;
    }
}

/// Asserts that `text`, such as a log line or the output of a process, does not
/// contain `marker`.
///
/// # Panics
///
/// Panics as [`assert_no_marker_in_labeled_text`] does.
pub fn assert_no_marker_in_text(text: &str, marker: &str) {
    assert_no_marker_in_labeled_text("rendered text", text, marker);
}

/// [`assert_no_marker_in_text`] with a `label` in front of the failure.
///
/// # Panics
///
/// Panics with the position of the first match and up to 48 bytes of context on
/// each side. The marker is replaced by `[marker]`, but another secret in the context
/// is not.
#[allow(clippy::panic, reason = "an assertion helper fails the calling test")]
pub fn assert_no_marker_in_labeled_text(label: &str, text: &str, marker: &str) {
    let Some(offset) = text.find(marker) else {
        return;
    };
    let redacted = text.replace(marker, "[marker]");
    let start = offset.saturating_sub(48);
    let end = offset
        .saturating_add("[marker]".len())
        .saturating_add(48)
        .min(redacted.len());
    let context = String::from_utf8_lossy(&redacted.as_bytes()[start..end]);
    let label = label.replace(marker, "[marker]");
    panic!(
        "{label}: rejected marker at byte offset {offset}; text length {}; context {context:?}",
        text.len(),
    );
}

/// Asserts that the text of `error` is `expected` and that it holds no
/// [`CREDENTIAL_MARKER`]. Then it logs the error for [`capture_refusal`].
///
/// # Panics
///
/// Panics when the error contains the marker or its text differs. The marker is
/// checked first, so a leak is reported as a leak.
pub fn assert_refusal_text(error: &(dyn std::error::Error + 'static), expected: &str) {
    assert_no_marker(error, CREDENTIAL_MARKER);
    assert_eq!(error.to_string(), expected);
    tracing::warn!(error = %error, debug = ?error, "refusal capture probe");
}

/// Runs `f` and asserts that its log output holds no [`CREDENTIAL_MARKER`].
///
/// `f` has to call [`assert_refusal_text`] on the same thread, because the
/// capture belongs to this thread.
///
/// # Panics
///
/// Panics when no refusal was logged, so that a lost event cannot pass as a clean
/// one. It also panics as [`RedactionStrictSubscriber::assert_clean`] does.
pub fn capture_refusal(f: impl FnOnce()) {
    let capture = RedactionStrictSubscriber::new([CREDENTIAL_MARKER]);
    capture.run(f);
    assert!(capture.captured_str().contains("refusal capture probe"));
    capture.assert_clean();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::panic_message;

    #[derive(Debug)]
    struct Leaf(&'static str);

    impl std::fmt::Display for Leaf {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(self.0)
        }
    }

    impl std::error::Error for Leaf {}

    /// An error that does not show its source, so only a walk of the chain finds
    /// the marker.
    struct Wrapper(Leaf);

    impl std::fmt::Debug for Wrapper {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("Wrapper")
        }
    }

    impl std::fmt::Display for Wrapper {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("wrapper")
        }
    }

    impl std::error::Error for Wrapper {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            Some(&self.0)
        }
    }

    #[test]
    fn marker_failure_reports_redacted_context_and_offset() {
        let marker = "MARKER_FIXTURE";
        let text = format!("{}{}{}{}", "a".repeat(60), marker, "é".repeat(3), marker);
        let message = panic_message(|| {
            assert_no_marker_in_labeled_text("fixture stderr", &text, marker);
        });
        assert!(message.contains("byte offset 60"));
        assert!(message.contains(&format!("text length {}", text.len())));
        assert!(message.contains("fixture stderr"));
        assert_eq!(message.matches("[marker]").count(), 2);
        assert!(!message.contains(marker));
    }

    #[test]
    fn marker_crossing_context_edge_is_fully_redacted() {
        let marker = "EDGE_ONLY_MARKER_FIXTURE";
        for gap in 43..48 {
            let text = format!("{}{}{}{}", "é".repeat(30), marker, "x".repeat(gap), marker);
            let message = panic_message(|| {
                assert_no_marker_in_labeled_text(&format!("fixture {marker}"), &text, marker);
            });
            assert!(message.contains("byte offset 60"));
            assert!(message.contains("fixture [marker]"));
            assert!(!message.contains("EDGE"));
        }
    }

    #[test]
    fn a_clean_chain_passes() {
        assert_no_marker(&Wrapper(Leaf("clean")), CREDENTIAL_MARKER);
    }

    #[test]
    #[should_panic(expected = "depth 1")]
    fn a_marker_in_the_source_chain_fails() {
        assert_no_marker(&Wrapper(Leaf(CREDENTIAL_MARKER)), CREDENTIAL_MARKER);
    }

    #[test]
    fn a_refusal_with_its_fixed_text_passes() {
        capture_refusal(|| assert_refusal_text(&Leaf("fixed text"), "fixed text"));
    }

    #[test]
    #[should_panic(expected = "contains the rejected value")]
    fn a_refusal_holding_the_marker_fails_on_the_marker() {
        assert_refusal_text(&Leaf(CREDENTIAL_MARKER), CREDENTIAL_MARKER);
    }

    #[test]
    #[should_panic(expected = "left == right")]
    fn a_refusal_with_another_text_fails() {
        assert_refusal_text(&Leaf("fixed text"), "other text");
    }

    #[test]
    #[should_panic(expected = "refusal capture probe")]
    fn a_capture_without_a_refusal_fails() {
        capture_refusal(|| {});
    }

    #[cfg(feature = "test-helpers")]
    #[test]
    fn the_seed_marker_is_a_secret_seed_strkey() {
        let marker = seed_marker();
        assert_eq!(marker.len(), 56);
        assert!(marker.starts_with('S'));
        assert!(stellar_strkey::ed25519::PrivateKey::from_string(&marker).is_ok());
    }
}
