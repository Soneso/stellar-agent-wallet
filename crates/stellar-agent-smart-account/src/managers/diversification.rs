//! Verifier diversification enforce-default trigger helper.
//!
//! Implements the `check_diversification_required` gate that runs inside
//! `sign_with_passkey_rule_inner` before signer-set divergence and wasm-hash
//! drift checks, so the cheapest local refusal fires first.
//!
//! # Trigger logic
//!
//! A rule fires the diversification gate when its pinned verifiers (read
//! from the audit-log-derived `PinnedHashesRecord`) belong to at most **one**
//! party: a Wasm pin is one party per distinct full hash, and the
//! external-reference pins that share an `owner_redacted` are one party
//! together.
//!
//! The gate reads no per-transaction value cap, because OZ
//! `stellar-contracts` v0.7.2 (SHA `a9c4216`) ships no per-transaction
//! value-cap policy. Every single-party rule therefore counts as high-value
//! (fail closed), and its `Required` result carries
//! `DiversificationCheck::SENTINEL_OBSERVED_VALUE_THRESHOLD_STROOPS` as the
//! observed value threshold. Callers opt out through the
//! `accept_single_verifier` argument of
//! [`crate::managers::credentials::CredentialsManager::sign_with_passkey_rule`].

use stellar_agent_core::audit_log::reader::PinnedHashesRecord;
use stellar_agent_core::audit_log::schema::WasmHashPin;

// ── Public(crate) types ──────────────────────────────────────────────────────

/// Result of [`check_diversification_required`].
///
/// Two-value closed set: the trigger either fires or does not. When it fires,
/// the caller must either refuse signing (returning
/// `CredentialsError::DiversificationRequired`) or emit a
/// `SaVerifierDiversificationOverride` audit row and proceed
/// (when `accept_single_verifier = true`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum DiversificationCheck {
    /// Rule's pinned verifiers belong to at least two parties. Signing
    /// proceeds normally.
    NotRequired,
    /// Rule's pinned verifiers belong to at most one party.
    /// Signing refuses unless the caller sets the `accept_single_verifier`
    /// opt-in of `sign_with_passkey_rule`.
    ///
    /// # Forensic fields
    ///
    /// All fields are pre-computed for the `SaError::VerifierDiversificationRequired`
    /// and `SaVerifierDiversificationOverride` audit entries emitted at the
    /// call site.
    Required {
        /// Context-rule identifier the trigger fired on.
        rule_id: u32,
        /// Redacted smart-account C-strkey (first-5-last-5).
        ///
        /// Pre-redacted at the call site via `redact_first5_last5`.
        smart_account_redacted: String,
        /// Labeled first-8 display projection of the first pinned verifier
        /// hash of this rule, for the forensic rows. When several pins
        /// collapse to one party (external references under one owner), this
        /// is the first pin's; empty when no pin is recorded.
        verifier_hash_first8: String,
        /// Observed per-tx value threshold of the rule: always
        /// [`DiversificationCheck::SENTINEL_OBSERVED_VALUE_THRESHOLD_STROOPS`],
        /// because the gate reads no value threshold from the rule.
        observed_value_threshold_stroops: i64,
    },
}

impl DiversificationCheck {
    /// Forensic sentinel for a rule value threshold the gate does not know.
    pub(crate) const SENTINEL_OBSERVED_VALUE_THRESHOLD_STROOPS: i64 = -1;
}

// ── Core check ───────────────────────────────────────────────────────────────

/// Checks whether the diversification enforce-default trigger fires for the
/// given rule.
///
/// # Arguments
///
/// - `rule_id`: context rule identifier.
/// - `smart_account_redacted`: pre-redacted (first-5-last-5) C-strkey of the
///   smart-account contract. The caller applies redaction before this function
///   to avoid logging the full contract address.
/// - `pinned_hashes`: audit-log-derived pinned hash record for the rule.
///   An absent record (no pin row found) carries
///   `pinned_verifier_hashes = []`, which is treated as single-verifier
///   (fail-CLOSED: a missing baseline means we cannot confirm diversity).
///
/// # Trigger conditions
///
/// - If the pinned verifiers belong to at least two parties: `NotRequired`
///   (diversity satisfied).
/// - Otherwise (at most one party, including an empty
///   `pinned_verifier_hashes`): `Required`, with
///   `observed_value_threshold_stroops` set to
///   [`DiversificationCheck::SENTINEL_OBSERVED_VALUE_THRESHOLD_STROOPS`].
///
/// # Parties
///
/// A party is whoever decides which verifier code runs. A Wasm pin counts
/// once per distinct full hash. External-reference pins count once per
/// `owner_redacted` of their [`ExecutableRefPin`], because one owner manages
/// every tag it holds: two references whose tags one owner manages are one
/// party. The redacted form can collide for two distinct owners, which only
/// counts fewer parties and makes the gate stricter. A pin whose
/// `owner_redacted` is the unsupported-address placeholder groups with every
/// other such pin into one party, the same stricter direction.
///
/// # Observable effect
///
/// `verify_pinned_verifier_against_chain` refuses every rule with more than
/// one pinned verifier (`MultiplePinnedHashesUnsupported`) after this gate
/// runs in `sign_with_passkey_rule`. For a two-pin rule the party count
/// therefore decides which refusal fires first, and whether a
/// `SaVerifierDiversificationOverride` row is written under the
/// `accept_single_verifier` opt-in; it promises no signing outcome.
///
/// [`ExecutableRefPin`]: stellar_agent_core::audit_log::schema::ExecutableRefPin
pub(crate) fn check_diversification_required(
    rule_id: u32,
    smart_account_redacted: &str,
    pinned_hashes: &PinnedHashesRecord,
) -> DiversificationCheck {
    // The gate runs before signer-set divergence and wasm-hash drift checks so
    // the cheapest local refusal fires first. If gate ordering ever becomes
    // load-bearing for forensic-row sequence, enforce it via a dedicated gate.
    let parties = verifier_party_count(pinned_hashes);

    // Pins from at least two parties: diversity satisfied.
    if parties >= 2 {
        return DiversificationCheck::NotRequired;
    }

    // Build forensic fields for the Required variant.
    let verifier_hash_first8 = pinned_hashes
        .pinned_verifier_hashes
        .first()
        .map(|hash| hash.first8_display())
        .unwrap_or_default();

    DiversificationCheck::Required {
        rule_id,
        smart_account_redacted: smart_account_redacted.to_owned(),
        verifier_hash_first8,
        observed_value_threshold_stroops:
            DiversificationCheck::SENTINEL_OBSERVED_VALUE_THRESHOLD_STROOPS,
    }
}

/// One party that decides which pinned verifier code runs.
#[derive(PartialEq, Eq, Hash)]
enum VerifierParty<'a> {
    /// A Wasm pin, identified by its full hash.
    Wasm(&'a WasmHashPin),
    /// The owner of one or more external-reference pins, by its redacted form.
    ReferenceOwner(&'a str),
}

/// Counts the distinct parties behind the pinned verifiers of `pinned_hashes`.
fn verifier_party_count(pinned_hashes: &PinnedHashesRecord) -> usize {
    pinned_hashes
        .pinned_verifier_hashes
        .iter()
        .enumerate()
        .map(
            |(position, hash)| match pinned_hashes.verifier_executable_ref(position) {
                Some(pin) => VerifierParty::ReferenceOwner(pin.owner_redacted.as_str()),
                None => VerifierParty::Wasm(hash),
            },
        )
        .collect::<std::collections::HashSet<_>>()
        .len()
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "test-only: infallible constructors for fixture PinnedHashesRecord values"
    )]

    use super::*;
    use stellar_agent_core::audit_log::reader::PinnedHashesRecord;
    use stellar_agent_core::audit_log::schema::ExecutableRefPin;
    use stellar_agent_core::observability::RedactedStrkey;

    // ── Fixture helpers ───────────────────────────────────────────────────────

    /// A full hash whose hex form repeats `pattern` to 64 characters.
    fn hash(pattern: &str) -> WasmHashPin {
        WasmHashPin::parse(&pattern.repeat(64 / pattern.len())).unwrap()
    }

    fn pinned_one(pattern: &str) -> PinnedHashesRecord {
        PinnedHashesRecord {
            pinned_verifier_hashes: vec![hash(pattern)],
            ..Default::default()
        }
    }

    fn pinned_two(h1: &str, h2: &str) -> PinnedHashesRecord {
        PinnedHashesRecord {
            pinned_verifier_hashes: vec![hash(h1), hash(h2)],
            ..Default::default()
        }
    }

    fn pinned_none() -> PinnedHashesRecord {
        PinnedHashesRecord::default()
    }

    /// An external-reference pin under `owner_redacted` with `tag`.
    fn reference_pin(owner_redacted: &str, tag: &str, pattern: &str) -> ExecutableRefPin {
        ExecutableRefPin {
            owner_redacted: RedactedStrkey::from_already_redacted(owner_redacted),
            tag: tag.to_owned(),
            ref_key_hex: format!("{tag:0>64}"),
            resolved_hash: hash(pattern),
        }
    }

    /// Verifier pins at the given hash patterns, each with its optional
    /// external-reference pin at the same position.
    fn pinned_with_refs(pins: Vec<(&str, Option<ExecutableRefPin>)>) -> PinnedHashesRecord {
        let (hashes, refs): (Vec<WasmHashPin>, Vec<Option<ExecutableRefPin>>) = pins
            .into_iter()
            .map(|(pattern, pin)| (hash(pattern), pin))
            .unzip();
        PinnedHashesRecord {
            pinned_verifier_hashes: hashes,
            pinned_verifier_executable_refs: refs,
            ..Default::default()
        }
    }

    // ── Test 1: ≥2 distinct verifier hashes → NotRequired ────────────────────

    /// A rule with 2 distinct pinned verifier hashes is not required to
    /// diversify.
    #[test]
    fn diversification_not_required_when_rule_has_two_verifiers() {
        let pinned = pinned_two("aabbccdd", "11223344");
        let result = check_diversification_required(1, "CAAAA...AAAAA", &pinned);
        assert_eq!(
            result,
            DiversificationCheck::NotRequired,
            "two distinct verifier hashes must return NotRequired"
        );
    }

    // ── Test 2: single verifier → Required (fail-CLOSED) ─────────────────────

    /// Verifies the fail-CLOSED posture on an unknown value threshold.
    ///
    /// The gate reads no value threshold from the rule, so it fires on every
    /// single-verifier rule and carries the sentinel as the observed value.
    #[test]
    fn diversification_required_when_undetermined_threshold_fail_closed() {
        let pinned = pinned_one("aabbccdd");
        let result = check_diversification_required(4, "CAAAA...AAAAA", &pinned);
        assert!(
            matches!(
                &result,
                DiversificationCheck::Required {
                    rule_id: 4,
                    observed_value_threshold_stroops:
                        DiversificationCheck::SENTINEL_OBSERVED_VALUE_THRESHOLD_STROOPS,
                    ..
                }
            ),
            "a single verifier must return Required with \
             observed_value_threshold_stroops = sentinel (fail-CLOSED); got: {result:?}"
        );
    }

    // ── Test 3: no pinned hashes → Required (fail-CLOSED, no baseline) ────────

    /// Verifies fail-CLOSED when no audit-log baseline exists for the rule.
    ///
    /// An absent `PinnedHashesRecord` (empty `pinned_verifier_hashes`) is
    /// treated as single-verifier, which triggers the Required variant with an
    /// empty `verifier_hash_first8` field.
    #[test]
    fn diversification_required_when_no_pinned_hashes_fail_closed() {
        let pinned = pinned_none();
        let result = check_diversification_required(5, "CAAAA...AAAAA", &pinned);
        assert!(
            matches!(
                &result,
                DiversificationCheck::Required {
                    rule_id: 5,
                    verifier_hash_first8,
                    ..
                } if verifier_hash_first8.is_empty()
            ),
            "no pinned hashes must return Required with empty verifier_hash_first8; \
             got: {result:?}"
        );
    }

    // ── Test 4: verifier_hash_first8 field is populated correctly ─────────────

    /// Verifies that the `Required` variant carries the first pinned verifier
    /// hash's first-8 hex chars.
    ///
    /// When the trigger fires, the forensic `verifier_hash_first8` field in the
    /// `Required` variant MUST be the display projection of
    /// `pinned_verifier_hashes[0]` so that the
    /// `SaError::VerifierDiversificationRequired` and
    /// `SaVerifierDiversificationOverride` audit entries carry the correct hash.
    #[test]
    fn diversification_required_carries_correct_verifier_hash_first8() {
        let pinned = pinned_one("deadbeef");
        let result = check_diversification_required(6, "CAAAA...AAAAA", &pinned);
        assert!(
            matches!(
                &result,
                DiversificationCheck::Required { verifier_hash_first8, .. }
                    if verifier_hash_first8 == "deadbeefdeadbeef"
            ),
            "Required.verifier_hash_first8 must project pinned_verifier_hashes[0]; \
             got: {result:?}"
        );
    }

    // ── Parties: external references group by owner ───────────────────────────

    /// Two external-reference verifiers whose tags one owner manages are one
    /// party, so the rule requires diversification, carrying the first pin's
    /// first-8.
    #[test]
    fn two_references_under_one_owner_are_one_party() {
        let pinned = pinned_with_refs(vec![
            (
                "aaaaaaaaaaaaaaaa",
                Some(reference_pin("GAAAA...AAWHF", "v1", "aaaaaaaaaaaaaaaa")),
            ),
            (
                "bbbbbbbbbbbbbbbb",
                Some(reference_pin("GAAAA...AAWHF", "v2", "bbbbbbbbbbbbbbbb")),
            ),
        ]);
        let result = check_diversification_required(7, "CAAAA...AAAAA", &pinned);
        assert!(
            matches!(
                &result,
                DiversificationCheck::Required { rule_id: 7, verifier_hash_first8, .. }
                    if verifier_hash_first8 == "aaaaaaaaaaaaaaaa"
            ),
            "two references under one owner must return Required; got: {result:?}"
        );
    }

    /// One external-reference pin and one Wasm pin are two parties.
    #[test]
    fn one_reference_and_one_wasm_pin_are_two_parties() {
        let pinned = pinned_with_refs(vec![
            (
                "aaaaaaaaaaaaaaaa",
                Some(reference_pin("GAAAA...AAWHF", "v1", "aaaaaaaaaaaaaaaa")),
            ),
            ("cccccccccccccccc", None),
        ]);
        let result = check_diversification_required(8, "CAAAA...AAAAA", &pinned);
        assert_eq!(result, DiversificationCheck::NotRequired);
    }

    /// Two external references under different owners are two parties.
    #[test]
    fn two_references_under_different_owners_are_two_parties() {
        let pinned = pinned_with_refs(vec![
            (
                "aaaaaaaaaaaaaaaa",
                Some(reference_pin("GAAAA...AAWHF", "v1", "aaaaaaaaaaaaaaaa")),
            ),
            (
                "aaaaaaaaaaaaaaaa",
                Some(reference_pin("GBBBB...BBBBB", "v1", "aaaaaaaaaaaaaaaa")),
            ),
        ]);
        let result = check_diversification_required(9, "CAAAA...AAAAA", &pinned);
        assert_eq!(result, DiversificationCheck::NotRequired);
    }

    /// Two Wasm pins of one hash are one party.
    #[test]
    fn two_wasm_pins_of_one_hash_are_one_party() {
        let pinned = pinned_two("aabbccdd", "aabbccdd");
        let result = check_diversification_required(10, "CAAAA...AAAAA", &pinned);
        assert!(
            matches!(result, DiversificationCheck::Required { rule_id: 10, .. }),
            "two pins of one Wasm hash must return Required; got: {result:?}"
        );
    }

    /// Two Wasm pins whose hashes differ only in the last byte are two
    /// parties, and so are two pins sharing the first eight bytes beside a
    /// third pin equal to the first: the count compares all 32 bytes.
    #[test]
    fn wasm_pins_differing_in_any_byte_are_distinct_parties() {
        let pinned = [0x42u8; 32];
        let mut last_byte = pinned;
        last_byte[31] = 0x00;
        let mut twin = pinned;
        twin[8..].fill(0x43);
        for hashes in [vec![pinned, last_byte], vec![pinned, twin, pinned]] {
            let record = PinnedHashesRecord {
                pinned_verifier_hashes: hashes.iter().copied().map(WasmHashPin::new).collect(),
                ..Default::default()
            };
            assert_eq!(verifier_party_count(&record), 2, "{hashes:02x?}");
            let result = check_diversification_required(12, "CAAAA...AAAAA", &record);
            assert_eq!(result, DiversificationCheck::NotRequired, "{hashes:02x?}");
        }
    }

    /// Two Wasm pins whose hashes share the first eight bytes and differ in
    /// a later byte are two parties: each runs different code.
    #[test]
    fn two_wasm_pins_sharing_a_prefix_are_two_parties() {
        let pinned = [0x42u8; 32];
        let mut twin = pinned;
        twin[8..].fill(0x43);
        let record = PinnedHashesRecord {
            pinned_verifier_hashes: vec![WasmHashPin::new(pinned), WasmHashPin::new(twin)],
            ..Default::default()
        };
        let result = check_diversification_required(11, "CAAAA...AAAAA", &record);
        assert_eq!(result, DiversificationCheck::NotRequired);
    }
}
