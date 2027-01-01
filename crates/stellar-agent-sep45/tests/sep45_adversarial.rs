//! SEP-45 adversarial fixtures.
//!
//! Tests (a) nonce-mismatch rejection, (b) entry-tampering detection, and (c)
//! ephemeral-key-per-request enforcement.
//!
//! # Feature gate
//!
//! The target requires `--features test-helpers`: its fixtures live in
//! `stellar_agent_sep45::test_helpers`, which the unit tests share.
//! ```sh
//! cargo test -p stellar-agent-sep45 --features test-helpers \
//!     --test sep45_adversarial
//! ```
//!
//! # Serial execution
//!
//! Tests run under `#[serial]` because they share process-global keyring and
//! HTTP state; concurrent execution would race.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test-only; panics acceptable in adversarial tests"
)]

use ed25519_dalek::SigningKey;
use stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE;
use stellar_agent_sep45::Sep45Error;
use stellar_agent_sep45::test_helpers::{
    CANONICAL_NONCE, CLIENT_ACCOUNT, CLIENT_ENTRY_INDEX, HOME_DOMAIN, SERVER_SEED,
    WEB_AUTH_CONTRACT, WEB_AUTH_DOMAIN, canonical_challenge, decode_entries, encode_entries,
    parse_challenge, server_signing_key_str, sign_entry, wrap,
};
use stellar_agent_soroban_auth::{
    AuthCredentialsVersion::{V1, V2},
    credentials_version, credentials_version_mut,
};
use stellar_xdr::{
    ScMap, ScMapEntry, ScString, ScVal, SorobanAddressCredentials, SorobanAuthorizationEntry,
    SorobanAuthorizedFunction, SorobanCredentials, VecM,
};

// ─────────────────────────────────────────────────────────────────────────────
// Adversarial fixture (a): nonce-reuse rejection
// ─────────────────────────────────────────────────────────────────────────────

/// Adversarial fixture (a) — nonce-mismatch across entries.
///
/// SEP-45 `sep-0045.md` step 9 of challenge validation requires that all
/// entries share the SAME nonce value. This test constructs a challenge where
/// the client entry carries a DIFFERENT nonce string than the server entry.
///
/// `parse_and_validate` is expected to return `Sep45Error::NonceMismatch`
/// at step 9 (after extracting the canonical nonce from the server/first entry
/// and checking all subsequent entries for consistency).
///
/// # Adversarial model
///
/// A malicious server could generate entries with inconsistent nonces to
/// force the client to sign a different context than the one claimed. The
/// client MUST detect this and reject the challenge before signing.
#[test]
#[serial_test::serial]
fn nonce_mismatch_across_entries_is_rejected() {
    let server_key = server_signing_key_str(&SERVER_SEED);

    // Build a challenge where the client entry has a DIFFERENT nonce.
    // The server entry nonce is CANONICAL_NONCE; the client entry nonce is TAMPERED.
    let tampered_nonce = "ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ";
    let xdr_b64 = challenge_with_client_arg("nonce", tampered_nonce);

    let result = stellar_agent_sep45::AuthorizationEntries::parse_and_validate(
        &xdr_b64,
        TESTNET_PASSPHRASE,
        WEB_AUTH_CONTRACT,
        HOME_DOMAIN,
        WEB_AUTH_DOMAIN,
        &server_key,
        None,
        CLIENT_ACCOUNT,
    );

    assert!(
        result.is_err(),
        "nonce-mismatch challenge must be rejected; got Ok(_)"
    );
    let err = result.unwrap_err();
    assert!(
        matches!(err, stellar_agent_sep45::Sep45Error::NonceMismatch { .. }),
        "expected Sep45Error::NonceMismatch for mismatched nonce in client entry; got {err:?}"
    );
    assert_eq!(
        err.wire_code(),
        "sep45.nonce_mismatch",
        "NonceMismatch wire_code must be 'sep45.nonce_mismatch'"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Adversarial fixture (b): entry-tampering detection
// ─────────────────────────────────────────────────────────────────────────────

/// Adversarial fixture (b) — web_auth_domain arg tampered in CLIENT entry.
///
/// A malicious server could construct a challenge where the client entry's
/// args map carries a different `web_auth_domain` than the server entry. Step
/// 9b of `parse_and_validate` enforces cross-entry consistency for all args
/// fields (`account`, `home_domain`, `web_auth_domain`, `web_auth_domain_account`,
/// `client_domain`) and returns `Sep45Error::WebAuthDomainMismatch` when the
/// client entry diverges from the server entry's reference values.
///
/// # Adversarial model
///
/// If the client entry's invocation carries a different `web_auth_domain` than
/// the server entry, the client would be signing a preimage over a different
/// context — potentially one controlled by an attacker. The client MUST detect
/// this cross-entry divergence and reject the challenge before signing.
#[test]
#[serial_test::serial]
fn tampered_web_auth_domain_in_client_entry_is_rejected() {
    let server_key = server_signing_key_str(&SERVER_SEED);

    // Build a challenge where the CLIENT entry carries a TAMPERED web_auth_domain.
    // The server entry keeps the canonical value.
    let tampered_domain = "attacker-controlled.example.com";
    let xdr_b64 = challenge_with_client_arg("web_auth_domain", tampered_domain);

    // Step 9b must detect the divergence between the server entry (canonical
    // web_auth_domain) and the client entry (tampered domain).
    let result = stellar_agent_sep45::AuthorizationEntries::parse_and_validate(
        &xdr_b64,
        TESTNET_PASSPHRASE,
        WEB_AUTH_CONTRACT,
        HOME_DOMAIN,
        WEB_AUTH_DOMAIN,
        &server_key,
        None,
        CLIENT_ACCOUNT,
    );

    assert!(
        result.is_err(),
        "tampered web_auth_domain in client entry must be rejected; got Ok(_)"
    );
    let err = result.unwrap_err();
    assert!(
        matches!(
            err,
            stellar_agent_sep45::Sep45Error::WebAuthDomainMismatch { .. }
        ),
        "expected Sep45Error::WebAuthDomainMismatch for client entry with tampered web_auth_domain; got {err:?}"
    );
    assert_eq!(
        err.wire_code(),
        "sep45.web_auth_domain_mismatch",
        "WebAuthDomainMismatch wire_code must be 'sep45.web_auth_domain_mismatch'"
    );
}

/// Adversarial fixture (b) part 2 — wrong expected_web_auth_contract triggers
/// `InvalidContractAddress`.
///
/// A challenge whose entries reference `WEB_AUTH_CONTRACT` must be rejected
/// when the caller passes a DIFFERENT `expected_web_auth_contract` parameter.
/// This defends against a server that claims to run at one contract address
/// while the client has a different address from the anchor's `stellar.toml`.
#[test]
#[serial_test::serial]
fn wrong_expected_contract_is_rejected() {
    let server_key = server_signing_key_str(&SERVER_SEED);

    let xdr_b64 = canonical_challenge([V1; 2]);

    // A DIFFERENT contract address than what is in the entries.
    let wrong_contract = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM";
    let result = stellar_agent_sep45::AuthorizationEntries::parse_and_validate(
        &xdr_b64,
        TESTNET_PASSPHRASE,
        wrong_contract, // differs from WEB_AUTH_CONTRACT in the entries
        HOME_DOMAIN,
        WEB_AUTH_DOMAIN,
        &server_key,
        None,
        CLIENT_ACCOUNT,
    );

    assert!(
        result.is_err(),
        "wrong expected_web_auth_contract must be rejected; got Ok(_)"
    );
    let err = result.unwrap_err();
    assert!(
        matches!(
            err,
            stellar_agent_sep45::Sep45Error::InvalidContractAddress { .. }
                | stellar_agent_sep45::Sep45Error::InvalidExpectedContractArg { .. }
        ),
        "expected InvalidContractAddress or InvalidExpectedContractArg; got {err:?}"
    );
}

/// Adversarial fixture (b) part 3 — invalid server signature is detected.
///
/// Constructs a well-formed challenge but signs the server entry with a
/// DIFFERENT key than the one passed as `expected_server_signing_key`.
/// `parse_and_validate` step 12 must detect the signature mismatch and return
/// `Sep45Error::InvalidServerSignature`.
#[test]
#[serial_test::serial]
fn wrong_server_signing_key_is_rejected() {
    // Build the challenge with SERVER_SEED (key A).
    let xdr_b64 = canonical_challenge([V1; 2]);

    // But pass a DIFFERENT key as expected_server_signing_key (key B).
    let different_seed = [2u8; 32];
    let different_server_key = server_signing_key_str(&different_seed);

    let result = stellar_agent_sep45::AuthorizationEntries::parse_and_validate(
        &xdr_b64,
        TESTNET_PASSPHRASE,
        WEB_AUTH_CONTRACT,
        HOME_DOMAIN,
        WEB_AUTH_DOMAIN,
        &different_server_key, // key B ≠ key A (used to sign the entries)
        None,
        CLIENT_ACCOUNT,
    );

    assert!(
        result.is_err(),
        "wrong expected_server_signing_key must be rejected; got Ok(_)"
    );
    let err = result.unwrap_err();
    // `parse_and_validate` checks the `web_auth_domain_account` arg (step 7)
    // BEFORE checking entry credentials at step 10.  The `web_auth_domain_account`
    // arg contains the actual server key (A); when the caller supplies a different
    // expected key (B), step 7 detects the mismatch as `WebAuthDomainAccountMismatch`.
    // All three error variants indicate the expected server key does not match
    // what the server returned — any is a valid fail-closed rejection.
    assert!(
        matches!(
            err,
            stellar_agent_sep45::Sep45Error::MissingServerEntry
                | stellar_agent_sep45::Sep45Error::InvalidServerSignature { .. }
                | stellar_agent_sep45::Sep45Error::WebAuthDomainAccountMismatch { .. }
        ),
        "expected MissingServerEntry, InvalidServerSignature, or WebAuthDomainAccountMismatch; got {err:?}"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Adversarial fixture (c): ephemeral-key-per-request enforcement
// ─────────────────────────────────────────────────────────────────────────────

/// Adversarial fixture (c) — ephemeral-key-per-request uniqueness.
///
/// Each call to the SEP-45 ephemeral signing flow generates a FRESH ed25519
/// key via `OsRng`. This test asserts that 50 consecutive seed generations
/// produce entirely distinct values — an attacker cannot predict or replay a
/// prior session by reusing a previous ephemeral public key.
///
/// # Security note
///
/// If this test fails, it means the CSPRNG is returning repeated values —
/// a critical security failure that would allow session reuse.
#[test]
#[serial_test::serial]
fn ephemeral_key_per_request_uniqueness_across_50_calls() {
    use std::collections::HashSet;
    use stellar_agent_sep45::ephemeral::{generate_ephemeral_seed, signing_key_from_seed};

    let mut pubkeys: HashSet<[u8; 32]> = HashSet::new();

    for i in 0..50 {
        let seed = generate_ephemeral_seed();
        let key = signing_key_from_seed(&seed);
        let pubkey = key.verifying_key().to_bytes();

        assert!(
            pubkeys.insert(pubkey),
            "duplicate ephemeral public key at call {i} (CSPRNG failure or key reuse); \
             pubkey_prefix = {:?}",
            &pubkey[..8]
        );
    }

    assert_eq!(pubkeys.len(), 50, "all 50 ephemeral keys must be distinct");
}

// ─────────────────────────────────────────────────────────────────────────────
// Fail-closed: entries without Address or AddressV2 credentials rejected
// ─────────────────────────────────────────────────────────────────────────────

/// A challenge entry carrying `SorobanCredentials::SourceAccount` must be
/// rejected fail-closed by `parse_and_validate`.
///
/// `SourceAccount` entries are not defined in the SEP-45 challenge protocol.
/// The implementation returns `UnsupportedCredentialType` immediately on
/// encountering an entry with neither `Address` nor `AddressV2` credentials at
/// step-10 role classification.
#[test]
#[serial_test::serial]
fn source_account_entry_is_rejected() {
    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
    use stellar_xdr::{
        Limits, SorobanAuthorizationEntries, SorobanAuthorizationEntry, SorobanAuthorizedFunction,
        SorobanAuthorizedInvocation, SorobanCredentials, VecM, WriteXdr,
    };

    // Build a SourceAccount entry with a proper invocation that would pass
    // step-3 (no sub-invocations), step-4 (ContractFn), step-5 (correct
    // contract address), and step-6 (function name == "web_auth_verify") —
    // so that the code reaches step-10 credential classification where the
    // SourceAccount branch must be rejected fail-closed.
    let contract_bytes = stellar_strkey::Contract::from_string(WEB_AUTH_CONTRACT)
        .unwrap()
        .0;
    let contract_address = stellar_xdr::ScAddress::Contract(stellar_xdr::ContractId(
        stellar_xdr::Hash(contract_bytes),
    ));

    // Minimal args map (required to pass step-7 args extraction).
    use stellar_xdr::{ScMap, ScMapEntry, ScString, ScSymbol, ScVal};
    let server_key_bytes = {
        use ed25519_dalek::SigningKey;
        SigningKey::from_bytes(&SERVER_SEED)
            .verifying_key()
            .to_bytes()
    };
    let server_g_str = format!("{}", stellar_strkey::ed25519::PublicKey(server_key_bytes));
    let args_map = ScVal::Map(Some(ScMap(
        vec![
            ScMapEntry {
                key: ScVal::Symbol(ScSymbol("account".try_into().unwrap())),
                val: ScVal::String(ScString(CLIENT_ACCOUNT.try_into().unwrap())),
            },
            ScMapEntry {
                key: ScVal::Symbol(ScSymbol("home_domain".try_into().unwrap())),
                val: ScVal::String(ScString(HOME_DOMAIN.try_into().unwrap())),
            },
            ScMapEntry {
                key: ScVal::Symbol(ScSymbol("nonce".try_into().unwrap())),
                val: ScVal::String(ScString(CANONICAL_NONCE.try_into().unwrap())),
            },
            ScMapEntry {
                key: ScVal::Symbol(ScSymbol("web_auth_domain".try_into().unwrap())),
                val: ScVal::String(ScString(WEB_AUTH_DOMAIN.try_into().unwrap())),
            },
            ScMapEntry {
                key: ScVal::Symbol(ScSymbol("web_auth_domain_account".try_into().unwrap())),
                val: ScVal::String(ScString(server_g_str.as_str().try_into().unwrap())),
            },
        ]
        .try_into()
        .unwrap(),
    )));

    let source_account_entry = SorobanAuthorizationEntry {
        credentials: SorobanCredentials::SourceAccount,
        root_invocation: SorobanAuthorizedInvocation {
            function: SorobanAuthorizedFunction::ContractFn(stellar_xdr::InvokeContractArgs {
                contract_address,
                function_name: stellar_xdr::ScSymbol("web_auth_verify".try_into().unwrap()),
                args: vec![args_map].try_into().unwrap(),
            }),
            sub_invocations: VecM::default(),
        },
    };

    let entries_xdr = SorobanAuthorizationEntries(vec![source_account_entry].try_into().unwrap());
    let mut out = Vec::new();
    entries_xdr
        .write_xdr(&mut stellar_xdr::Limited::new(&mut out, Limits::none()))
        .unwrap();
    let b64 = BASE64_STANDARD.encode(&out);

    let server_key = server_signing_key_str(&SERVER_SEED);
    let result = stellar_agent_sep45::AuthorizationEntries::parse_and_validate(
        &b64,
        TESTNET_PASSPHRASE,
        WEB_AUTH_CONTRACT,
        HOME_DOMAIN,
        WEB_AUTH_DOMAIN,
        &server_key,
        None,
        CLIENT_ACCOUNT,
    );

    assert!(
        result.is_err(),
        "SourceAccount entry must be rejected; got Ok(_)"
    );
    let err = result.unwrap_err();
    assert!(
        matches!(
            err,
            stellar_agent_sep45::Sep45Error::UnsupportedCredentialType { .. }
        ),
        "expected UnsupportedCredentialType for SourceAccount entry; got {err:?}"
    );
    assert_eq!(err.wire_code(), "sep45.unsupported_credential_type");
}

/// A challenge entry carrying `SorobanCredentials::AddressWithDelegates` is
/// rejected with its index, in every position of a challenge of either form.
#[test]
#[serial_test::serial]
fn delegate_entry_is_rejected_with_its_index() {
    for form in [V1, V2] {
        let mut entries = decode_entries(&canonical_challenge([form; 2]));
        entries.push(entries[1].clone());
        for index in 0..entries.len() {
            let mut entries = entries.clone();
            entries[index].credentials = SorobanCredentials::AddressWithDelegates(
                stellar_xdr::SorobanAddressCredentialsWithDelegates {
                    address_credentials: credentials_version(&entries[index].credentials)
                        .unwrap()
                        .1
                        .clone(),
                    delegates: VecM::default(),
                },
            );

            let err = parse_challenge(&encode_entries(entries), None).unwrap_err();
            assert!(
                matches!(
                    err,
                    Sep45Error::UnsupportedCredentialType { entry_index } if entry_index == index
                ),
                "expected UnsupportedCredentialType at {index}, got {err:?}"
            );
            assert_eq!(err.wire_code(), "sep45.unsupported_credential_type");
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// The server signature is bound to the form and the fields of its entry
// ─────────────────────────────────────────────────────────────────────────────

/// Asserts that step 12 refuses the challenge because the signature does not
/// verify, not because of its shape or its public key.
fn assert_signature_does_not_verify(entries: Vec<SorobanAuthorizationEntry>, case: &str) {
    let err = parse_challenge(&encode_entries(entries), None).unwrap_err();
    assert!(
        matches!(
            &err,
            Sep45Error::InvalidServerSignature { detail }
                if detail.starts_with("ed25519 verification failed")
        ),
        "{case}: expected a failed verification, got {err:?}"
    );
}

/// A server entry signed for one form and presented in the other is rejected,
/// whatever the form of the client entry.
#[test]
#[serial_test::serial]
fn server_entry_presented_in_the_other_form_is_rejected() {
    for (signed, presented) in [(V1, V2), (V2, V1)] {
        for client_form in [V1, V2] {
            let xdr_b64 = canonical_challenge([signed, client_form]);
            parse_challenge(&xdr_b64, None).expect("the form that was signed is accepted");

            let mut entries = decode_entries(&xdr_b64);
            let (_, creds) = credentials_version(&entries[0].credentials).unwrap();
            entries[0].credentials = wrap(presented, creds.clone());
            assert_signature_does_not_verify(
                entries,
                &format!("signed {signed:?}, presented {presented:?}, client {client_form:?}"),
            );
        }
    }
}

/// A changed nonce, expiration, invocation or address in an `AddressV2` server
/// entry is rejected.
#[test]
#[serial_test::serial]
fn changed_v2_server_entry_is_rejected() {
    let entries = decode_entries(&canonical_challenge([V2, V2]));
    let with_server_creds = |change: &dyn Fn(&mut SorobanAddressCredentials)| {
        let mut entries = entries.clone();
        change(
            credentials_version_mut(&mut entries[0].credentials)
                .unwrap()
                .1,
        );
        entries
    };

    assert_signature_does_not_verify(with_server_creds(&|creds| creds.nonce += 1), "nonce");
    assert_signature_does_not_verify(
        with_server_creds(&|creds| creds.signature_expiration_ledger += 1),
        "expiration",
    );

    // Every entry gets the same additional argument and the argument checks
    // ignore its key, so only the signature covers it.
    let mut changed = entries.clone();
    for entry in &mut changed {
        push_named_arg(
            entry,
            ScVal::Symbol("zz_extra".try_into().unwrap()),
            ScVal::Bool(true),
        );
    }
    assert_signature_does_not_verify(changed, "invocation");

    // The role is assigned by the address, so an entry of another address is
    // not the server entry.
    let (_, client_creds) = credentials_version(&entries[CLIENT_ENTRY_INDEX].credentials).unwrap();
    let other_address = with_server_creds(&|creds| creds.address = client_creds.address.clone());
    assert!(matches!(
        parse_challenge(&encode_entries(other_address.clone()), None),
        Err(Sep45Error::MissingServerEntry)
    ));

    // A signature the server key made for another address does not verify for
    // the server's own address.
    let signature = server_signature(&other_address[0]);
    assert_signature_does_not_verify(
        with_server_creds(&|creds| creds.signature = signature.clone()),
        "address",
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Every entry carries the same arguments
// ─────────────────────────────────────────────────────────────────────────────

fn server_signature(entry: &SorobanAuthorizationEntry) -> ScVal {
    sign_entry(
        &SigningKey::from_bytes(&SERVER_SEED),
        TESTNET_PASSPHRASE,
        &entry.credentials,
        &entry.root_invocation,
    )
}

fn change_args(entry: &mut SorobanAuthorizationEntry, change: impl FnOnce(&mut Vec<ScVal>)) {
    let SorobanAuthorizedFunction::ContractFn(call) = &mut entry.root_invocation.function else {
        panic!("expected a contract call");
    };
    let mut args = call.args.to_vec();
    change(&mut args);
    call.args = args.try_into().unwrap();
}

fn change_named_args(
    entry: &mut SorobanAuthorizationEntry,
    change: impl FnOnce(&mut Vec<ScMapEntry>),
) {
    change_args(entry, |args| {
        let ScVal::Map(Some(map)) = &args[0] else {
            panic!("expected the args map");
        };
        let mut map = map.to_vec();
        change(&mut map);
        args[0] = ScVal::Map(Some(ScMap(map.try_into().unwrap())));
    });
}

fn push_named_arg(entry: &mut SorobanAuthorizationEntry, key: ScVal, val: ScVal) {
    change_named_args(entry, |map| map.push(ScMapEntry { key, val }));
}

/// The canonical challenge with another value of the argument `name` in the
/// client entry only.
fn challenge_with_client_arg(name: &str, value: &str) -> String {
    let mut entries = decode_entries(&canonical_challenge([V1; 2]));
    change_named_args(&mut entries[CLIENT_ENTRY_INDEX], |map| {
        let key = ScVal::Symbol(name.try_into().unwrap());
        let arg = map.iter_mut().find(|arg| arg.key == key).unwrap();
        arg.val = ScVal::String(ScString(value.try_into().unwrap()));
    });
    encode_entries(entries)
}

/// Applies `change` to a canonical challenge of each form, signs its server
/// entry again, and asserts the refusal with exactly `detail`, so the message
/// repeats nothing the server sent.
fn assert_changed_args_are_rejected(
    change: impl Fn(&mut [SorobanAuthorizationEntry]),
    detail: &str,
) {
    for form in [V1, V2] {
        let mut entries = decode_entries(&canonical_challenge([form; 2]));
        change(&mut entries);
        let signature = server_signature(&entries[0]);
        credentials_version_mut(&mut entries[0].credentials)
            .unwrap()
            .1
            .signature = signature;

        let err = parse_challenge(&encode_entries(entries), None).unwrap_err();
        assert!(
            matches!(&err, Sep45Error::InvalidArgsFormat { detail: found } if found == detail),
            "{form:?}: expected InvalidArgsFormat with {detail:?}, got {err:?}"
        );
        assert_eq!(err.wire_code(), "sep45.invalid_args_format");
    }
}

/// `client_domain` and `client_domain_account` only in the client entry are
/// rejected: the caller asked for no client domain, and step 7 reads the first
/// entry only.
#[test]
#[serial_test::serial]
fn client_domain_only_in_the_client_entry_is_rejected() {
    assert_changed_args_are_rejected(
        |entries| {
            for (key, val) in [
                ("client_domain", "attacker.example.com"),
                ("client_domain_account", &server_signing_key_str(&[3; 32])),
            ] {
                push_named_arg(
                    &mut entries[CLIENT_ENTRY_INDEX],
                    ScVal::Symbol(key.try_into().unwrap()),
                    ScVal::String(ScString(val.try_into().unwrap())),
                );
            }
        },
        "the args of entry 1 differ from the args of entry 0",
    );
}

/// A second positional argument is rejected in the client entry, in the first
/// entry, and in every entry.
#[test]
#[serial_test::serial]
fn second_positional_argument_is_rejected() {
    let push = |entry: &mut SorobanAuthorizationEntry| {
        change_args(entry, |args| args.push(ScVal::U32(7)));
    };
    assert_changed_args_are_rejected(
        |entries| push(&mut entries[CLIENT_ENTRY_INDEX]),
        "the args of entry 1 differ from the args of entry 0",
    );
    assert_changed_args_are_rejected(
        |entries| push(&mut entries[0]),
        "entry 0 holds more than one positional argument",
    );
    assert_changed_args_are_rejected(
        |entries| entries.iter_mut().for_each(push),
        "entry 0 holds more than one positional argument",
    );
}

/// A key that is not a Symbol, which the named checks ignore, is rejected when
/// only the client entry carries it.
#[test]
#[serial_test::serial]
fn key_of_another_type_only_in_the_client_entry_is_rejected() {
    assert_changed_args_are_rejected(
        |entries| {
            push_named_arg(
                &mut entries[CLIENT_ENTRY_INDEX],
                ScVal::U32(7),
                ScVal::String(ScString("transfer".try_into().unwrap())),
            );
        },
        "the args of entry 1 differ from the args of entry 0",
    );
}

/// Two sequential simulated `auth_with_ephemeral_key` calls produce distinct
/// ephemeral public keys — pure unit form of fixture (c).
///
/// Exercises the seed-generation path directly without any network I/O.
#[test]
#[serial_test::serial]
fn two_sequential_auth_calls_use_distinct_ephemeral_keys() {
    use stellar_agent_sep45::ephemeral::{generate_ephemeral_seed, signing_key_from_seed};

    let seed_call_1 = generate_ephemeral_seed();
    let seed_call_2 = generate_ephemeral_seed();

    let key_call_1 = signing_key_from_seed(&seed_call_1);
    let key_call_2 = signing_key_from_seed(&seed_call_2);

    let pub1 = key_call_1.verifying_key().to_bytes();
    let pub2 = key_call_2.verifying_key().to_bytes();

    assert_ne!(
        pub1, pub2,
        "two consecutive auth-flow simulations must produce distinct ephemeral public keys"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// signature_expiration_ledger validation in sign_client_entry
// ─────────────────────────────────────────────────────────────────────────────

/// `signature_expiration_ledger == 0` is rejected by `sign_client_entry` with
/// `Sep45Error::InvalidSignatureExpirationLedger`.
///
/// Callers must supply a non-zero future ledger sequence from their RPC layer
/// (e.g. `current_ledger + 100`). A value of 0 indicates the caller did not
/// derive an expiration and must be rejected before any signature computation.
#[test]
#[serial_test::serial]
fn sign_client_entry_zero_expiration_rejected() {
    use stellar_agent_sep45::client::Sep45Client;
    use stellar_agent_sep45::ephemeral::{sign_challenge_for_test, signing_key_from_seed};
    use zeroize::Zeroizing;

    let xdr_b64 = canonical_challenge([V1; 2]);
    let challenge = parse_challenge(&xdr_b64, None).expect("valid challenge must parse");

    let client = Sep45Client::new_for_unit_test(TESTNET_PASSPHRASE).expect("client");
    let key = signing_key_from_seed(&Zeroizing::new([0x42u8; 32]));

    // signature_expiration_ledger == 0 must be rejected.
    let err = sign_challenge_for_test(&challenge, &key, &client, 0).unwrap_err();
    assert!(
        matches!(
            err,
            stellar_agent_sep45::Sep45Error::InvalidSignatureExpirationLedger { .. }
        ),
        "expected InvalidSignatureExpirationLedger for zero expiration; got {err:?}"
    );
    assert_eq!(err.wire_code(), "sep45.invalid_signature_expiration_ledger");
}
