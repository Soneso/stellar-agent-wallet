//! BLAKE3 digests and ed25519 signatures of policy documents.
//!
//! An owner key signs three kinds of digest: a policy body, an owner
//! rotation, and a reset of the window state. The last two start with their own
//! domain text, so a signature for one purpose is not valid for another.
//!
//! Hashing and verification take public inputs only, so they need no constant
//! time. Signing takes a secret key.

use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};

use crate::policy::PolicyError;

/// Computes the BLAKE3 digest that the owner signs.
///
/// For a policy, the input must be the output of
/// [`super::canonical::canonical_bytes`]. The input must be public: hashing
/// secret bytes here would need a new look at timing.
#[must_use]
pub fn digest(canonical_bytes: &[u8]) -> [u8; 32] {
    let h = blake3::hash(canonical_bytes);
    *h.as_bytes()
}

/// Verifies the owner's ed25519 signature over `digest`.
///
/// `profile` only names the profile in the error. The error lists no rules; the
/// loader adds them.
///
/// # Errors
///
/// Returns [`PolicyError::OwnerSignatureInvalid`] when `owner_pubkey` is not a
/// valid point or the signature does not verify.
pub fn verify(
    digest: &[u8; 32],
    signature: &[u8; 64],
    owner_pubkey: &[u8; 32],
    profile: &str,
) -> Result<(), PolicyError> {
    let key =
        VerifyingKey::from_bytes(owner_pubkey).map_err(|_| PolicyError::OwnerSignatureInvalid {
            profile: profile.to_owned(),
            rules_with_signed_optional_keys: Vec::new(),
        })?;

    let sig = Signature::from_bytes(signature);

    // `verify_strict` also refuses keys and signature points of small order.
    // With such a key one signature can be valid for several messages.
    key.verify_strict(digest, &sig)
        .map_err(|_| PolicyError::OwnerSignatureInvalid {
            profile: profile.to_owned(),
            rules_with_signed_optional_keys: Vec::new(),
        })
}

/// Signs `digest` with the owner key. [`verify`] accepts the result.
///
/// For a policy, `digest` must be the [`digest`] of its canonical bytes; the
/// loader refuses a signature over anything else. The policy file holds the
/// result as hex.
///
/// # Examples
///
/// ```
/// use ed25519_dalek::SigningKey;
/// use stellar_agent_core::policy::v1::signature::{digest, sign, verify};
///
/// let signing_key = SigningKey::from_bytes(&[7; 32]);
/// let pubkey = signing_key.verifying_key().to_bytes();
///
/// let d = digest(b"version = 1\nscope = \"profile:default\"\n");
/// verify(&d, &sign(&d, &signing_key), &pubkey, "alice").unwrap();
/// ```
#[must_use]
pub fn sign(digest: &[u8; 32], signing_key: &SigningKey) -> [u8; 64] {
    // Ed25519 derives the nonce from the key and the message (RFC 8032, section
    // 5.1.6), so no random source can weaken the signature.
    signing_key.sign(digest).to_bytes()
}

/// Computes the digest the previous owner signs to hand a policy over.
///
/// The message is `stellar-agent-owner-rotation-v1`, the previous and the new
/// public key, and the digest of the canonical body without either signature
/// table. Each key and digest has exactly 32 bytes, so no field can run into
/// the next.
///
/// # Errors
/// Returns an error when the body has no canonical form.
pub fn owner_rotation_digest(
    raw: &str,
    previous_owner: &[u8; 32],
    new_owner: &[u8; 32],
) -> Result<[u8; 32], PolicyError> {
    let body = super::canonical::owner_rotation_bytes(raw)?;
    let mut message = b"stellar-agent-owner-rotation-v1".to_vec();
    message.extend_from_slice(previous_owner);
    message.extend_from_slice(new_owner);
    message.extend_from_slice(&digest(&body));
    Ok(digest(&message))
}

/// The facts that an owner signs to authorize a reset of the window state.
///
/// The signer is the pinned owner, or the enrolled owner when no pin exists and
/// the installation is not enabled. A reset clears rolling usage and keeps the
/// use of total budgets. The store hash, the generations, and the
/// challenge bind the signature to one state of the store and one attempt, so
/// it cannot authorize a later reset.
#[derive(Debug, Clone, Copy)]
pub struct WindowResetStatement<'a> {
    /// The selected profile name.
    pub profile: &'a str,
    /// The profile's CAIP-2 chain identifier.
    pub chain_id: &'a str,
    /// SHA-256 of the store bytes read, or `None` when absent.
    pub store_sha256: Option<[u8; 32]>,
    /// The generation observed before reset, or `None` when absent.
    pub generation_before: Option<u64>,
    /// The successor's new generation.
    pub generation_after: u64,
    /// The bounded reason recorded in the audit row.
    pub reason: &'a str,
    /// The audit row's request identifier.
    pub request_id: &'a str,
    /// The store's challenge for this reset.
    pub challenge: [u8; 32],
}

/// Computes the domain-separated BLAKE3 digest of a reset statement.
///
/// A string carries its byte length as a big-endian `u32`. An optional field is
/// a zero byte when absent, or a one byte followed by its value. Generations
/// are big-endian `u64` values. The lengths and markers keep two different
/// statements from having the same message.
#[must_use]
pub fn window_reset_digest(statement: &WindowResetStatement<'_>) -> [u8; 32] {
    fn string(message: &mut Vec<u8>, value: &str) {
        message.extend_from_slice(&(value.len() as u32).to_be_bytes());
        message.extend_from_slice(value.as_bytes());
    }
    let mut message = b"stellar-agent-window-reset-v1".to_vec();
    string(&mut message, statement.profile);
    string(&mut message, statement.chain_id);
    match statement.store_sha256 {
        None => message.push(0),
        Some(hash) => {
            message.push(1);
            message.extend_from_slice(&hash);
        }
    }
    match statement.generation_before {
        None => message.push(0),
        Some(generation) => {
            message.push(1);
            message.extend_from_slice(&generation.to_be_bytes());
        }
    }
    message.extend_from_slice(&statement.generation_after.to_be_bytes());
    string(&mut message, statement.reason);
    string(&mut message, statement.request_id);
    message.extend_from_slice(&statement.challenge);
    digest(&message)
}

/// Builds an `[owner_rotation]` table signed by the previous owner.
///
/// The caller must insert the table before the new owner signs the policy,
/// because that signature covers it.
///
/// # Errors
/// Returns an error when the body has no canonical form.
pub fn build_owner_rotation(
    raw: &str,
    previous_key: &SigningKey,
    new_owner: &[u8; 32],
) -> Result<toml_edit::Table, PolicyError> {
    let previous_owner = previous_key.verifying_key().to_bytes();
    let digest = owner_rotation_digest(raw, &previous_owner, new_owner)?;
    let mut table = toml_edit::Table::new();
    table["previous_owner"] = toml_edit::value(
        stellar_strkey::ed25519::PublicKey(previous_owner)
            .to_string()
            .to_string(),
    );
    table["new_owner"] = toml_edit::value(
        stellar_strkey::ed25519::PublicKey(*new_owner)
            .to_string()
            .to_string(),
    );
    table["sig"] = toml_edit::value(crate::hex::encode(&previous_key.sign(&digest).to_bytes()));
    Ok(table)
}

/// The fields of a well-formed `[owner_rotation]` table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwnerRotation {
    /// The owner the statement hands the policy over from.
    pub previous_owner: [u8; 32],
    /// The owner the statement authorizes.
    pub new_owner: [u8; 32],
    /// The previous owner's signature over [`owner_rotation_digest`].
    pub sig: [u8; 64],
}

/// Parses the `[owner_rotation]` table of `doc`; `None` when it is absent.
///
/// The table holds exactly `previous_owner` and `new_owner`, each a G-strkey,
/// and `sig`, 128 hex digits. This function does not verify the signature;
/// [`verify_owner_rotation`] does.
///
/// # Errors
/// Returns [`PolicyError::PolicyFileParseFailed`] naming the defect.
pub fn parse_owner_rotation(
    doc: &toml_edit::DocumentMut,
) -> Result<Option<OwnerRotation>, PolicyError> {
    let malformed = |detail: String| PolicyError::PolicyFileParseFailed { detail };
    let Some(item) = doc.get("owner_rotation") else {
        return Ok(None);
    };
    let table = item
        .as_table_like()
        .ok_or_else(|| malformed("`owner_rotation` must be a table".into()))?;
    super::schema::reject_unknown_keys(
        table,
        super::schema::OWNER_ROTATION_KEYS,
        Some("owner_rotation"),
        "the owner rotation table",
    )?;
    let text = |key: &str| {
        table
            .get(key)
            .ok_or_else(|| malformed(format!("`[owner_rotation].{key}` is missing")))?
            .as_str()
            .ok_or_else(|| malformed(format!("`[owner_rotation].{key}` must be a string")))
    };
    let owner = |key: &str| {
        stellar_strkey::ed25519::PublicKey::from_string(text(key)?)
            .map(|key| key.0)
            .map_err(|_| malformed(format!("`[owner_rotation].{key}` must be a G-strkey")))
    };
    let previous_owner = owner("previous_owner")?;
    let new_owner = owner("new_owner")?;
    let sig = decode_signature_hex(text("sig")?)
        .ok_or_else(|| malformed("`[owner_rotation].sig` must be 128 hex characters".into()))?;
    Ok(Some(OwnerRotation {
        previous_owner,
        new_owner,
        sig,
    }))
}

/// Decodes exactly 64 bytes of hex digits in either case.
fn decode_signature_hex(hex: &str) -> Option<[u8; 64]> {
    if hex.len() != 128 || !hex.is_ascii() {
        return None;
    }
    let (first, second) = hex.split_at(64);
    let mut out = [0_u8; 64];
    out[..32].copy_from_slice(&crate::hex::decode_hex32(first).ok()?);
    out[32..].copy_from_slice(&crate::hex::decode_hex32(second).ok()?);
    Some(out)
}

/// Verifies that `previous_owner` signed the handover of this policy body to
/// `new_owner`.
///
/// `previous_owner` must be the pinned owner. The table names its own previous
/// owner, and a caller that trusted that name would accept a statement by
/// anyone.
///
/// # Errors
/// Returns [`PolicyError::OwnerRotationRequired`] for an absent statement and
/// [`PolicyError::PolicyFileParseFailed`] for a malformed table. Returns
/// [`PolicyError::OwnerRotationInvalid`] for a statement that names other
/// owners or whose signature does not authorize this body.
pub fn verify_owner_rotation(
    raw: &str,
    previous_owner: &[u8; 32],
    new_owner: &[u8; 32],
) -> Result<(), PolicyError> {
    let invalid = || PolicyError::OwnerRotationInvalid;
    let doc = raw
        .parse::<toml_edit::DocumentMut>()
        .map_err(|e| PolicyError::toml_syntax(raw, &e))?;
    let rotation = parse_owner_rotation(&doc)?.ok_or(PolicyError::OwnerRotationRequired)?;
    if rotation.previous_owner != *previous_owner || rotation.new_owner != *new_owner {
        return Err(invalid());
    }
    let digest = owner_rotation_digest(raw, previous_owner, new_owner)?;
    let key = VerifyingKey::from_bytes(previous_owner).map_err(|_| invalid())?;
    key.verify_strict(&digest, &Signature::from_bytes(&rotation.sig))
        .map_err(|_| invalid())
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use ed25519_dalek::Signer;
    use rand_core::OsRng;

    use super::*;

    fn make_keypair() -> (ed25519_dalek::SigningKey, [u8; 32]) {
        let sk = ed25519_dalek::SigningKey::from_bytes(&{
            let mut bytes = [0u8; 32];
            rand_core::RngCore::fill_bytes(&mut OsRng, &mut bytes);
            bytes
        });
        let pk = sk.verifying_key().to_bytes();
        (sk, pk)
    }

    const CANONICAL: &[u8] = b"version = 1\nscope = \"profile:default\"\n";

    #[test]
    fn window_reset_digest_binds_every_field() {
        let statement = WindowResetStatement {
            profile: "reset",
            chain_id: "stellar:mainnet",
            store_sha256: Some([0x11; 32]),
            generation_before: Some(7),
            generation_after: 8,
            reason: "repair",
            request_id: "request",
            challenge: [0x33; 32],
        };
        let expected = window_reset_digest(&statement);
        for changed in [
            WindowResetStatement {
                profile: "other",
                ..statement
            },
            WindowResetStatement {
                chain_id: "stellar:testnet",
                ..statement
            },
            WindowResetStatement {
                store_sha256: None,
                ..statement
            },
            WindowResetStatement {
                store_sha256: Some([0x22; 32]),
                ..statement
            },
            WindowResetStatement {
                generation_before: None,
                ..statement
            },
            WindowResetStatement {
                generation_before: Some(6),
                ..statement
            },
            WindowResetStatement {
                generation_after: 9,
                ..statement
            },
            WindowResetStatement {
                reason: "recover",
                ..statement
            },
            WindowResetStatement {
                request_id: "another-request",
                ..statement
            },
            WindowResetStatement {
                challenge: [0x44; 32],
                ..statement
            },
        ] {
            assert_ne!(expected, window_reset_digest(&changed), "{changed:?}");
        }
        let mut message = b"stellar-agent-window-reset-v1".to_vec();
        message.extend_from_slice(&5u32.to_be_bytes());
        message.extend_from_slice(b"reset");
        message.extend_from_slice(&15u32.to_be_bytes());
        message.extend_from_slice(b"stellar:mainnet");
        message.push(1);
        message.extend_from_slice(&[0x11; 32]);
        message.push(1);
        message.extend_from_slice(&7u64.to_be_bytes());
        message.extend_from_slice(&8u64.to_be_bytes());
        message.extend_from_slice(&6u32.to_be_bytes());
        message.extend_from_slice(b"repair");
        message.extend_from_slice(&7u32.to_be_bytes());
        message.extend_from_slice(b"request");
        message.extend_from_slice(&[0x33; 32]);
        assert_eq!(expected, digest(&message));
        assert_eq!(
            crate::hex::encode(&expected),
            "4ad77789fe3d9671ee323cd4e4b8fc896e157c3841dd33076edda655fbc31f35"
        );
    }

    /// The identity point as owner and the identity commitment with a zero
    /// scalar as signature: ordinary verification accepts it for every
    /// message, and strict verification refuses the small-order key.
    #[test]
    fn strict_verification_refuses_a_weak_key_vector() {
        use ed25519_dalek::Verifier as _;
        let mut owner = [0u8; 32];
        owner[0] = 0x01;
        let mut signature = [0u8; 64];
        signature[0] = 0x01;
        let d = digest(b"weak key vector");
        let key = VerifyingKey::from_bytes(&owner).expect("the identity point decodes");
        key.verify(&d, &Signature::from_bytes(&signature))
            .expect("ordinary verification accepts the weak key vector");
        assert!(matches!(
            verify(&d, &signature, &owner, "weak"),
            Err(PolicyError::OwnerSignatureInvalid { .. })
        ));
    }

    // ── digest_deterministic ─────────────────────────────────────────────────

    #[test]
    fn digest_deterministic() {
        let d1 = digest(CANONICAL);
        let d2 = digest(CANONICAL);
        assert_eq!(d1, d2, "digest must be deterministic for the same input");
    }

    #[test]
    fn digest_different_inputs_produce_different_hashes() {
        let d1 = digest(CANONICAL);
        let d2 = digest(b"version = 2\nscope = \"profile:default\"\n");
        assert_ne!(d1, d2, "different inputs must produce different digests");
    }

    // ── verify_valid_signature ───────────────────────────────────────────────

    #[test]
    fn verify_valid_signature() {
        let (sk, pk) = make_keypair();
        let d = digest(CANONICAL);
        let sig: [u8; 64] = sk.sign(&d).to_bytes();
        verify(&d, &sig, &pk, "alice").expect("valid signature must verify successfully");
    }

    // ── verify_wrong_key_rejected ────────────────────────────────────────────

    #[test]
    fn verify_wrong_key_rejected() {
        let (sk, _pk) = make_keypair();
        let (_sk2, pk2) = make_keypair();

        let d = digest(CANONICAL);
        let sig: [u8; 64] = sk.sign(&d).to_bytes();

        let err = verify(&d, &sig, &pk2, "alice").unwrap_err();
        assert!(
            matches!(
                err,
                PolicyError::OwnerSignatureInvalid { ref profile, .. } if profile == "alice"
            ),
            "wrong key must produce OwnerSignatureInvalid for the correct profile, got: {err:?}"
        );
    }

    // ── verify_corrupted_sig_rejected ────────────────────────────────────────

    #[test]
    fn verify_corrupted_sig_rejected() {
        let (sk, pk) = make_keypair();
        let d = digest(CANONICAL);
        let mut sig: [u8; 64] = sk.sign(&d).to_bytes();

        // Flip a bit in the signature.
        sig[0] ^= 0x01;

        let err = verify(&d, &sig, &pk, "bob").unwrap_err();
        assert!(
            matches!(
                err,
                PolicyError::OwnerSignatureInvalid { ref profile, .. } if profile == "bob"
            ),
            "corrupted signature must produce OwnerSignatureInvalid, got: {err:?}"
        );
    }

    // ── verify_invalid_pubkey_rejected ───────────────────────────────────────

    #[test]
    fn verify_invalid_pubkey_rejected() {
        let (sk, _) = make_keypair();
        let d = digest(CANONICAL);
        let sig: [u8; 64] = sk.sign(&d).to_bytes();

        // `[0u8; 32]` encodes a small-order Curve25519 point (y = 0), not the
        // signing key; strict verification rejects it.
        let invalid_pk = [0u8; 32];
        let result = verify(&d, &sig, &invalid_pk, "charlie");
        if result.is_ok() {
            panic!("verification with wrong key (all-zeros) must not succeed");
        }
    }

    // ── verify_wrong_digest_rejected ─────────────────────────────────────────

    #[test]
    fn verify_wrong_digest_rejected() {
        let (sk, pk) = make_keypair();
        let d = digest(CANONICAL);
        let sig: [u8; 64] = sk.sign(&d).to_bytes();

        // Verify against a different digest.
        let mut wrong_digest = d;
        wrong_digest[0] ^= 0x01;

        let err = verify(&wrong_digest, &sig, &pk, "dave").unwrap_err();
        assert!(
            matches!(err, PolicyError::OwnerSignatureInvalid { .. }),
            "wrong digest must produce OwnerSignatureInvalid, got: {err:?}"
        );
    }

    // ── sign is the exact inverse of verify ───────────────────────────────────

    #[test]
    fn sign_then_verify_round_trip() {
        let (sk, pk) = make_keypair();
        let d = digest(CANONICAL);
        let sig = sign(&d, &sk);
        verify(&d, &sig, &pk, "alice").expect("sign output must verify under the matching key");
    }

    #[test]
    fn sign_matches_dalek_signer_trait() {
        // The free `sign` must produce byte-identical output to the trait method
        // the loader's read side implicitly relies on via `verify_strict`.
        let (sk, _pk) = make_keypair();
        let d = digest(CANONICAL);
        let via_fn = sign(&d, &sk);
        let via_trait: [u8; 64] = sk.sign(&d).to_bytes();
        assert_eq!(
            via_fn, via_trait,
            "sign must equal the raw ed25519 signature over the digest"
        );
    }

    #[test]
    fn sign_is_deterministic() {
        // RFC 8032 ed25519 is deterministic: same key + same digest → same sig.
        let (sk, _pk) = make_keypair();
        let d = digest(CANONICAL);
        assert_eq!(
            sign(&d, &sk),
            sign(&d, &sk),
            "signing the same digest with the same key must be deterministic"
        );
    }

    #[test]
    fn sign_wrong_key_is_rejected_by_verify() {
        let (sk, _pk) = make_keypair();
        let (_sk2, pk2) = make_keypair();
        let d = digest(CANONICAL);
        let sig = sign(&d, &sk);
        let err = verify(&d, &sig, &pk2, "alice").unwrap_err();
        assert!(
            matches!(err, PolicyError::OwnerSignatureInvalid { .. }),
            "a signature must not verify under a different owner key, got: {err:?}"
        );
    }

    fn owner_rotation_fixture() -> (SigningKey, SigningKey, &'static str, toml_edit::Table) {
        let old = SigningKey::from_bytes(&[51; 32]);
        let new = SigningKey::from_bytes(&[52; 32]);
        let raw = "version = 2\nscope = \"profile:operator\"\nsequence = 2\n";
        let table = build_owner_rotation(raw, &old, &new.verifying_key().to_bytes()).unwrap();
        (old, new, raw, table)
    }

    #[test]
    fn rotation_statement_binds_the_domain_keys_and_body_and_is_signed_by_new_owner() {
        let (old, new, raw, table) = owner_rotation_fixture();
        let old_public = old.verifying_key().to_bytes();
        let new_public = new.verifying_key().to_bytes();
        let sig = decode_signature_hex(table["sig"].as_str().unwrap()).unwrap();
        let mut message = b"stellar-agent-owner-rotation-v1".to_vec();
        message.extend(old_public);
        message.extend(new_public);
        message.extend(digest(
            &super::super::canonical::canonical_bytes(raw).unwrap(),
        ));
        old.verifying_key()
            .verify_strict(&digest(&message), &Signature::from_bytes(&sig))
            .unwrap();
        let mut doc = raw.parse::<toml_edit::DocumentMut>().unwrap();
        doc["owner_rotation"] = toml_edit::Item::Table(table);
        assert_eq!(
            owner_rotation_digest(&doc.to_string(), &old_public, &new_public).unwrap(),
            digest(&message)
        );
        let outer = digest(&super::super::canonical::canonical_bytes(&doc.to_string()).unwrap());
        let outer_sig = sign(&outer, &new);
        doc["owner_rotation"]["sig"] = toml_edit::value("00".repeat(64));
        let changed = digest(&super::super::canonical::canonical_bytes(&doc.to_string()).unwrap());
        assert!(verify(&changed, &outer_sig, &new_public, "operator").is_err());
    }

    /// Parsing refuses each malformed shape of the table and accepts the
    /// well-formed one.
    #[test]
    fn owner_rotation_parse_refuses_each_malformed_shape() {
        let (old, new, raw, table) = owner_rotation_fixture();
        let mut valid = raw.parse::<toml_edit::DocumentMut>().unwrap();
        valid["owner_rotation"] = toml_edit::Item::Table(table);
        let parsed = parse_owner_rotation(&valid).unwrap().unwrap();
        assert_eq!(parsed.previous_owner, old.verifying_key().to_bytes());
        assert_eq!(parsed.new_owner, new.verifying_key().to_bytes());
        assert_eq!(
            parse_owner_rotation(&raw.parse::<toml_edit::DocumentMut>().unwrap()).unwrap(),
            None
        );
        let upper = valid["owner_rotation"]["sig"]
            .as_str()
            .unwrap()
            .to_ascii_uppercase();
        let mut doc = valid.clone();
        doc["owner_rotation"]["sig"] = toml_edit::value(upper);
        assert_eq!(parse_owner_rotation(&doc).unwrap().unwrap(), parsed);
        for (defect, expected) in [
            ("non_table", "`owner_rotation` must be a table"),
            ("missing", "`[owner_rotation].sig` is missing"),
            (
                "unknown",
                "owner_rotation: unknown key; the owner rotation table accepts previous_owner, \
                 new_owner, sig",
            ),
            (
                "non_string",
                "`[owner_rotation].new_owner` must be a string",
            ),
            (
                "strkey",
                "`[owner_rotation].previous_owner` must be a G-strkey",
            ),
            (
                "sig_hex",
                "`[owner_rotation].sig` must be 128 hex characters",
            ),
            (
                "sig_sign",
                "`[owner_rotation].sig` must be 128 hex characters",
            ),
            (
                "sig_non_ascii",
                "`[owner_rotation].sig` must be 128 hex characters",
            ),
            (
                "sig_length",
                "`[owner_rotation].sig` must be 128 hex characters",
            ),
        ] {
            let mut doc = valid.clone();
            match defect {
                "non_table" => doc["owner_rotation"] = toml_edit::value("statement"),
                "missing" => {
                    doc["owner_rotation"].as_table_mut().unwrap().remove("sig");
                }
                "unknown" => doc["owner_rotation"]["extra"] = toml_edit::value("x"),
                "non_string" => doc["owner_rotation"]["new_owner"] = toml_edit::value(5),
                "strkey" => doc["owner_rotation"]["previous_owner"] = toml_edit::value("GABC"),
                "sig_hex" => doc["owner_rotation"]["sig"] = toml_edit::value("zz".repeat(64)),
                "sig_sign" => doc["owner_rotation"]["sig"] = toml_edit::value("+f".repeat(64)),
                "sig_non_ascii" => {
                    doc["owner_rotation"]["sig"] =
                        toml_edit::value(format!("{0}\u{e9}{0}", "0".repeat(63)));
                }
                _ => doc["owner_rotation"]["sig"] = toml_edit::value("00".repeat(63)),
            }
            let error = parse_owner_rotation(&doc).unwrap_err();
            assert!(
                matches!(&error, PolicyError::PolicyFileParseFailed { detail } if detail.starts_with(expected)),
                "{defect}: {error:?}"
            );
        }
    }
}
