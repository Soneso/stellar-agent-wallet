//! The capabilities a toolset can declare.

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

use crate::ToolsetFormatError;
use crate::error::CAPABILITY_TOKEN_CHARSET_RULE;

/// The `metadata` key that carries the capability manifest.
pub(crate) const CAPABILITY_KEY: &str = "stellar-agent-capabilities";

/// Prefix of the `metadata` keys that only the wallet defines.
pub(crate) const RESERVED_PREFIX: &str = "stellar-agent-";

/// The token that no manifest may declare.
const SIGN_TRANSACTION_TOKEN: &str = "sign-transaction";

const SIGN_PAYMENT_TOKEN: &str = "sign-payment";

const SIGN_RULE_CREATE_TOKEN: &str = "sign-rule-create";

/// A wallet operation that a toolset may declare in its manifest.
///
/// There is no variant for `sign-transaction`: a manifest that declares it is
/// refused with [`ToolsetFormatError::BareSignTransactionForbidden`].
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Capability {
    /// Read account balances.
    ReadBalance,

    /// Propose a transaction without signing or submitting it.
    ProposeTransaction,

    /// Suggest a destination address for a payment.
    SuggestDestination,

    /// Observe ledger events.
    ObserveEvent,

    /// Sign and submit a payment.
    ///
    /// Declaring it grants nothing. A call needs a current first-invoke grant,
    /// which an operator approves for a destination, an asset and an amount
    /// range.
    ///
    /// A profile with mainnet protections queues no request for a grant, so a call
    /// without one is refused there.
    ///
    /// The grant does not approve a payment. The policies of the payment and of
    /// the toolset call decide whether the payment needs its own approval.
    SignPayment,

    /// Read the agent's own context rules.
    ///
    /// It is separate from [`Self::ReadBalance`], so that a toolset that needs
    /// balances does not also see the rules.
    ReadRules,

    /// Install a proposed context rule on-chain.
    ///
    /// Declaring it grants nothing. A call needs a current first-invoke grant,
    /// which an operator approves for one smart account.
    ///
    /// The grant does not approve a rule. Each commit also needs the operator's
    /// approval of the stored proposal.
    SignRuleCreate,
}

impl Capability {
    /// Returns `true` if the capability uses the agent's signing key.
    ///
    /// The installer requires an auditor attestation for a toolset that declares
    /// such a capability, unless the operator overrides it.
    #[must_use]
    pub fn is_key_touching(self) -> bool {
        // No wildcard arm: a new variant must be classified here, or it could
        // pass the attestation gate unnoticed. Deriving a key counts as using it.
        match self {
            Self::ReadBalance => false,
            Self::ProposeTransaction => false,
            Self::SuggestDestination => false,
            Self::ObserveEvent => false,
            Self::SignPayment => true,
            Self::ReadRules => false,
            Self::SignRuleCreate => true,
        }
    }
}

impl fmt::Display for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReadBalance => f.write_str("read-balance"),
            Self::ProposeTransaction => f.write_str("propose-transaction"),
            Self::SuggestDestination => f.write_str("suggest-destination"),
            Self::ObserveEvent => f.write_str("observe-event"),
            Self::SignPayment => f.write_str("sign-payment"),
            Self::ReadRules => f.write_str("read-rules"),
            Self::SignRuleCreate => f.write_str("sign-rule-create"),
        }
    }
}

/// The set of capabilities a toolset declares.
///
/// An empty set is valid and allows no action.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CapabilitySet(BTreeSet<Capability>);

impl CapabilitySet {
    /// Creates an empty set.
    #[must_use]
    pub fn empty() -> Self {
        Self(BTreeSet::new())
    }

    /// Returns `true` if the set contains no capabilities.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Returns the number of capabilities in the set.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns `true` if the set contains `cap`.
    #[must_use]
    pub fn contains(&self, cap: Capability) -> bool {
        self.0.contains(&cap)
    }

    /// Iterates over the capabilities in the order of the enum variants.
    pub fn iter(&self) -> impl Iterator<Item = Capability> + '_ {
        self.0.iter().copied()
    }
}

impl IntoIterator for CapabilitySet {
    type Item = Capability;
    type IntoIter = std::collections::btree_set::IntoIter<Capability>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

/// Writes the capabilities as an array of their manifest tokens.
impl Serialize for CapabilitySet {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = s.serialize_seq(Some(self.0.len()))?;
        for cap in &self.0 {
            seq.serialize_element(&cap.to_string())?;
        }
        seq.end()
    }
}

/// Reads an array of manifest tokens from a stored record.
///
/// A token that fails the charset rule and the token `sign-transaction` refuse
/// the whole record. The installer writes neither, so such a record is corrupt
/// or edited.
///
/// A well-formed unknown token is skipped and grants nothing. The pin tag and
/// the attestation signature are checked over the reduced set. A record that was
/// signed with such a token therefore fails, and one to which it was added later
/// still verifies.
impl<'de> Deserialize<'de> for CapabilitySet {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct CapSetVisitor;

        impl<'de> de::Visitor<'de> for CapSetVisitor {
            type Value = CapabilitySet;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an array of capability token strings")
            }

            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut set = BTreeSet::new();
                while let Some(token) = seq.next_element::<String>()? {
                    if !token.chars().all(is_valid_token_char) {
                        return Err(de::Error::custom(CAPABILITY_TOKEN_CHARSET_RULE));
                    }

                    match match_capability_token(&token) {
                        Ok(cap) => {
                            set.insert(cap);
                        }
                        Err(ToolsetFormatError::UnknownCapability) => {}
                        Err(_) => {
                            return Err(de::Error::custom(
                                "capability token 'sign-transaction' is forbidden in a \
                                 stored record; the record is structurally malformed",
                            ));
                        }
                    }
                }
                Ok(CapabilitySet(set))
            }
        }

        d.deserialize_seq(CapSetVisitor)
    }
}

/// Parses the text of the `stellar-agent-capabilities` key.
///
/// The charset check runs before the name match, so a case variant or homoglyph
/// of a token is refused as malformed. A repeated token is allowed.
pub(crate) fn parse_capability_value(value: &str) -> Result<CapabilitySet, ToolsetFormatError> {
    let mut set = BTreeSet::new();

    for token in value.split_ascii_whitespace() {
        if !token.chars().all(is_valid_token_char) {
            return Err(ToolsetFormatError::CapabilityTokenInvalidChar);
        }

        let cap = match_capability_token(token)?;
        set.insert(cap);
    }

    Ok(CapabilitySet(set))
}

/// The charset shared by capability tokens and the toolset `name`.
#[inline]
pub(crate) fn is_valid_token_char(ch: char) -> bool {
    ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-'
}

/// Public test-helper for `parse_capability_value`.
///
/// Exposed under `#[cfg(any(test, feature = "test-helpers"))]` so sibling
/// crates can build `CapabilitySet` values in tests without reimplementing
/// the parse logic.
///
/// This function has the same behaviour as the internal `parse_capability_value`.
///
/// # Errors
///
/// Same as `parse_capability_value`.
#[cfg(any(test, feature = "test-helpers"))]
pub fn parse_capability_value_pub(value: &str) -> Result<CapabilitySet, ToolsetFormatError> {
    parse_capability_value(value)
}

fn match_capability_token(token: &str) -> Result<Capability, ToolsetFormatError> {
    match token {
        SIGN_TRANSACTION_TOKEN => Err(ToolsetFormatError::BareSignTransactionForbidden),
        "read-balance" => Ok(Capability::ReadBalance),
        "propose-transaction" => Ok(Capability::ProposeTransaction),
        "suggest-destination" => Ok(Capability::SuggestDestination),
        "observe-event" => Ok(Capability::ObserveEvent),
        SIGN_PAYMENT_TOKEN => Ok(Capability::SignPayment),
        "read-rules" => Ok(Capability::ReadRules),
        SIGN_RULE_CREATE_TOKEN => Ok(Capability::SignRuleCreate),
        _ => Err(ToolsetFormatError::UnknownCapability),
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use super::*;

    // ── Happy path ────────────────────────────────────────────────────────────

    #[test]
    fn empty_value_yields_empty_set() {
        assert!(parse_capability_value("").unwrap().is_empty());
    }

    #[test]
    fn whitespace_only_yields_empty_set() {
        assert!(parse_capability_value("   \t  ").unwrap().is_empty());
    }

    #[test]
    fn all_taxonomy_tokens_parse() {
        let set = parse_capability_value(
            "read-balance propose-transaction suggest-destination observe-event sign-payment",
        )
        .unwrap();
        assert!(set.contains(Capability::ReadBalance));
        assert!(set.contains(Capability::ProposeTransaction));
        assert!(set.contains(Capability::SuggestDestination));
        assert!(set.contains(Capability::ObserveEvent));
        assert!(set.contains(Capability::SignPayment));
        assert_eq!(set.len(), 5);
    }

    // ── sign-payment is declarable and parses to SignPayment ─────────────────

    #[test]
    fn sign_payment_parses_to_sign_payment_capability() {
        let set = parse_capability_value("sign-payment").unwrap();
        assert!(set.contains(Capability::SignPayment));
        assert_eq!(set.len(), 1);
    }

    // ── sign-rule-create is declarable and parses to SignRuleCreate ──────────

    #[test]
    fn sign_rule_create_parses_to_sign_rule_create_capability() {
        let set = parse_capability_value("sign-rule-create").unwrap();
        assert!(set.contains(Capability::SignRuleCreate));
        assert_eq!(set.len(), 1);
    }

    #[test]
    fn sign_rule_create_display_roundtrip() {
        assert_eq!(Capability::SignRuleCreate.to_string(), "sign-rule-create");
    }

    #[test]
    fn sign_payment_display_roundtrip() {
        assert_eq!(Capability::SignPayment.to_string(), "sign-payment");
    }

    #[test]
    fn duplicate_tokens_deduplicate() {
        let set = parse_capability_value("read-balance read-balance read-balance").unwrap();
        assert_eq!(set.len(), 1);
    }

    // ── No-bare-sign airtightness ─────────────────────────────────────────────

    #[test]
    fn bare_sign_transaction_forbidden() {
        let err = parse_capability_value("sign-transaction").unwrap_err();
        assert!(
            matches!(err, ToolsetFormatError::BareSignTransactionForbidden),
            "expected BareSignTransactionForbidden, got {err:?}"
        );
    }

    #[test]
    fn sign_transaction_uppercase_refused_at_charset_gate() {
        // "Sign-Transaction" has uppercase; the charset gate catches it BEFORE
        // the name-match step, so it must be CapabilityTokenInvalidChar,
        // never BareSignTransactionForbidden or UnknownCapability.
        let err = parse_capability_value("Sign-Transaction").unwrap_err();
        assert!(
            matches!(err, ToolsetFormatError::CapabilityTokenInvalidChar),
            "expected CapabilityTokenInvalidChar, got {err:?}"
        );
    }

    #[test]
    fn sign_transaction_all_caps_refused_at_charset_gate() {
        let err = parse_capability_value("SIGN-TRANSACTION").unwrap_err();
        assert!(
            matches!(err, ToolsetFormatError::CapabilityTokenInvalidChar),
            "expected CapabilityTokenInvalidChar, got {err:?}"
        );
    }

    #[test]
    fn sign_transaction_underscore_refused_at_charset_gate() {
        let err = parse_capability_value("sign_transaction").unwrap_err();
        assert!(
            matches!(err, ToolsetFormatError::CapabilityTokenInvalidChar),
            "expected CapabilityTokenInvalidChar, got {err:?}"
        );
    }

    #[test]
    fn sign_transaction_whitespace_padded_refused() {
        // Whitespace tokenisation strips leading/trailing whitespace,
        // so " sign-transaction " produces the exact token "sign-transaction"
        // which then hits BareSignTransactionForbidden.
        let err = parse_capability_value(" sign-transaction ").unwrap_err();
        assert!(
            matches!(err, ToolsetFormatError::BareSignTransactionForbidden),
            "expected BareSignTransactionForbidden, got {err:?}"
        );
    }

    #[test]
    fn sign_transaction_unicode_homoglyph_refused_at_charset_gate() {
        // Use Cyrillic 'ѕ' (U+0455) which looks like 's'; the charset gate must
        // refuse it as CapabilityTokenInvalidChar.
        let homoglyph = "ѕign-transaction"; // Cyrillic ѕ, not ASCII s
        let err = parse_capability_value(homoglyph).unwrap_err();
        assert!(
            matches!(err, ToolsetFormatError::CapabilityTokenInvalidChar),
            "expected CapabilityTokenInvalidChar, got {err:?}"
        );
    }

    #[test]
    fn read_balance_homoglyph_refused_at_charset_gate() {
        // Cyrillic 'а' (U+0430) looks like ASCII 'a'
        let homoglyph = "re\u{0430}d-balance"; // 'а' instead of 'a'
        let err = parse_capability_value(homoglyph).unwrap_err();
        assert!(
            matches!(err, ToolsetFormatError::CapabilityTokenInvalidChar),
            "expected CapabilityTokenInvalidChar, got {err:?}"
        );
    }

    #[test]
    fn unknown_token_refused() {
        let err = parse_capability_value("send-xdr").unwrap_err();
        assert!(
            matches!(err, ToolsetFormatError::UnknownCapability),
            "expected UnknownCapability, got {err:?}"
        );
    }

    #[test]
    fn tab_in_token_refused_at_charset_gate() {
        // A token containing a tab that survived tokenisation would be caught by
        // the charset gate.  (Tokenisation on ASCII whitespace should strip tabs,
        // but an embedded tab in a long token could arrive here; test it.)
        let s = "read\tbalance";
        // split_ascii_whitespace will split on \t, producing "read" and "balance"
        // both of which are unknown tokens (not in taxonomy).
        let err = parse_capability_value(s).unwrap_err();
        assert!(
            matches!(err, ToolsetFormatError::UnknownCapability),
            "got {err:?}"
        );
    }

    // ── CapabilitySet Deserialize tests ──────────────────────────────────────

    #[test]
    fn deserialize_sign_transaction_is_serde_error() {
        // A stored record with "sign-transaction" must be a deserialize error,
        // NOT a silent drop.
        let json = r#"["sign-transaction"]"#;
        let result: Result<CapabilitySet, _> = serde_json::from_str(json);
        assert!(
            result.is_err(),
            "deserialising sign-transaction must be a serde error, not a silent drop"
        );
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("sign-transaction"),
            "error message must mention the forbidden token: {msg}"
        );
    }

    #[test]
    fn deserialize_known_tokens_roundtrip() {
        // Known tokens deserialise successfully.
        let json = r#"["read-balance","propose-transaction","suggest-destination","observe-event","sign-payment"]"#;
        let set: CapabilitySet = serde_json::from_str(json).unwrap();
        assert!(set.contains(Capability::ReadBalance));
        assert!(set.contains(Capability::ProposeTransaction));
        assert!(set.contains(Capability::SuggestDestination));
        assert!(set.contains(Capability::ObserveEvent));
        assert!(set.contains(Capability::SignPayment));
        assert_eq!(set.len(), 5);
    }

    #[test]
    fn deserialize_sign_payment_is_ok() {
        // sign-payment is a valid capability token and must deserialise to SignPayment.
        let json = r#"["sign-payment"]"#;
        let set: CapabilitySet = serde_json::from_str(json).unwrap();
        assert!(
            set.contains(Capability::SignPayment),
            "sign-payment must deserialise to SignPayment variant"
        );
    }

    #[test]
    fn deserialize_sign_rule_create_is_ok() {
        let json = r#"["sign-rule-create"]"#;
        let set: CapabilitySet = serde_json::from_str(json).unwrap();
        assert!(
            set.contains(Capability::SignRuleCreate),
            "sign-rule-create must deserialise to SignRuleCreate variant"
        );
    }

    #[test]
    fn deserialize_unknown_token_silently_skipped() {
        // Unknown tokens (future capabilities) are silently skipped so old
        // binaries can load records written by new binaries.
        let json = r#"["read-balance","future-unknown-cap"]"#;
        let set: CapabilitySet = serde_json::from_str(json).unwrap();
        assert!(set.contains(Capability::ReadBalance));
        assert_eq!(set.len(), 1);
    }

    #[test]
    fn stored_invalid_charset_token_stays_out_of_the_serde_error() {
        let err = serde_json::from_str::<CapabilitySet>(r#"["credmarker7!"]"#).unwrap_err();
        assert!(
            err.to_string().starts_with(
                "capability token must contain only characters from [a-z0-9-] at line 1"
            ),
            "{err}"
        );
        assert!(!format!("{err:?}").contains("credmarker7"), "{err:?}");
    }

    #[test]
    fn deserialize_invalid_charset_token_is_serde_error() {
        // A token with invalid chars in a stored record is a serde error.
        let json = r#"["read-balance","UPPERCASE"]"#;
        let result: Result<CapabilitySet, _> = serde_json::from_str(json);
        assert!(
            result.is_err(),
            "deserialising a token with invalid charset must be a serde error"
        );
    }

    #[test]
    fn serialize_deserialize_roundtrip() {
        let set = parse_capability_value("read-balance propose-transaction").unwrap();
        let json = serde_json::to_string(&set).unwrap();
        let restored: CapabilitySet = serde_json::from_str(&json).unwrap();
        assert_eq!(set, restored);
    }

    // ── CapabilitySet API ─────────────────────────────────────────────────────

    #[test]
    fn capability_set_iter_is_sorted() {
        let set = parse_capability_value("observe-event read-balance propose-transaction").unwrap();
        let v: Vec<Capability> = set.iter().collect();
        // BTreeSet order = the Ord-derived order on Capability variants
        // (ReadBalance < ProposeTransaction < SuggestDestination < ObserveEvent < SignPayment)
        assert_eq!(v[0], Capability::ReadBalance);
        assert_eq!(v[1], Capability::ProposeTransaction);
        assert_eq!(v[2], Capability::ObserveEvent);
    }

    #[test]
    fn into_iterator_consumes_set_by_value() {
        // Exercises the `IntoIterator for CapabilitySet` impl: consume the set
        // by value with a `for` loop and assert all inserted capabilities are
        // yielded exactly once.
        let set =
            parse_capability_value("read-balance propose-transaction suggest-destination").unwrap();
        assert_eq!(set.len(), 3);

        let mut seen = Vec::new();
        for cap in set {
            seen.push(cap);
        }

        // BTreeSet iteration is sorted; verify the yielded order.
        assert_eq!(seen.len(), 3);
        assert_eq!(seen[0], Capability::ReadBalance);
        assert_eq!(seen[1], Capability::ProposeTransaction);
        assert_eq!(seen[2], Capability::SuggestDestination);
    }

    #[test]
    fn capability_display() {
        assert_eq!(Capability::ReadBalance.to_string(), "read-balance");
        assert_eq!(
            Capability::ProposeTransaction.to_string(),
            "propose-transaction"
        );
        assert_eq!(
            Capability::SuggestDestination.to_string(),
            "suggest-destination"
        );
        assert_eq!(Capability::ObserveEvent.to_string(), "observe-event");
        assert_eq!(Capability::SignPayment.to_string(), "sign-payment");
        assert_eq!(Capability::ReadRules.to_string(), "read-rules");
        assert_eq!(Capability::SignRuleCreate.to_string(), "sign-rule-create");
    }

    // ── is_key_touching ───────────────────────────────────────────────────────
    //
    // Exhaustive table: every variant must be explicitly classified.
    // Adding a variant without updating the match arm produces a compile error.

    #[test]
    fn sign_payment_is_key_touching() {
        assert!(
            Capability::SignPayment.is_key_touching(),
            "SignPayment must be key-touching (accesses signing key)"
        );
    }

    #[test]
    fn sign_rule_create_is_key_touching() {
        assert!(
            Capability::SignRuleCreate.is_key_touching(),
            "SignRuleCreate must be key-touching (installs a rule via the signing key)"
        );
    }

    #[test]
    fn non_signing_capabilities_are_not_key_touching() {
        // Exhaustive check: every non-signing variant must return false.
        // This list MUST be updated if a new variant is added.
        let non_key_touching = [
            Capability::ReadBalance,
            Capability::ProposeTransaction,
            Capability::SuggestDestination,
            Capability::ObserveEvent,
        ];
        for cap in non_key_touching {
            assert!(
                !cap.is_key_touching(),
                "{cap} must NOT be key-touching (does not access signing key)"
            );
        }
    }

    #[test]
    fn is_key_touching_exhaustive_table() {
        // Complete classification table.  When a new variant is added, the match
        // arm in is_key_touching will fail to compile until classified, and this
        // table should be updated accordingly.
        let table: &[(Capability, bool)] = &[
            (Capability::ReadBalance, false),
            (Capability::ProposeTransaction, false),
            (Capability::SuggestDestination, false),
            (Capability::ObserveEvent, false),
            (Capability::SignPayment, true),
            (Capability::ReadRules, false),
            (Capability::SignRuleCreate, true),
        ];
        for (cap, expected) in table {
            assert_eq!(
                cap.is_key_touching(),
                *expected,
                "is_key_touching({cap}) should be {expected}"
            );
        }
    }
}
