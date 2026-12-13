//! Integration tests for the `stellar-agent-network::keyring` module.
//!
//! # Scenarios covered
//!
//! 1. Successful seed lookup, signing, and signature verification.
//! 2. Public-key mismatch: `AuthError::SignerKeyMismatch` before signing.
//! 3. Missing entry: `AuthError::KeyringNotFound`.
//! 4. Invalid stored S-strkey: `AuthError::KeyringNotFound` without the stored value.
//! 5. Deletion after handle construction: signing refuses the missing entry.
//! 6. Cleanup trait bounds and live secret bytes before drop.
//! 7. With `test-hooks`, a caught signing panic and a sentinel-drop counter.
//! 8. Signature length: `sign_tx_payload` returns exactly 64 bytes.
//! 9. Cached public key: `public_key()` returns the correct key without keyring re-load.
//! 10. Host-swap detection: construct handle, swap entry value, sign -> `SignerKeyMismatch`.
//!
//! # Test isolation and serialization
//!
//! All tests share a process-global default keyring store
//! (`keyring_core::set_default_store`).  To prevent races from parallel test
//! execution, every test in this file is annotated `#[serial]` using the
//! `serial_test` crate. Tests that access the store install `keyring_mock`
//! and include their name and a nanosecond timestamp in entry service names.
//!
//! # Cleanup observations
//!
//! `secret_accessible_before_drop` in `signing/software.rs` compares live bytes
//! with the input before dropping the key.
//! The structural test here checks `ZeroizeOnDrop` bounds and live boxed bytes.
//! See [`stellar_agent_network::signing::software`] for the seed-home custody contract.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    unused_variables,
    reason = "test-only; panics and unwraps are acceptable in integration tests"
)]

use ed25519_dalek::Verifier;
use serial_test::serial;
use stellar_agent_core::{
    error::{AuthError, ErrorCategory, WalletError},
    profile::schema::KeyringEntryRef,
};
use stellar_agent_network::keyring::signer_from_keyring;
use stellar_agent_test_support::keyring_mock::{
    self, gstrkey_for_seed, sstrkey_for_seed, store_sstrkey,
};

// ─── helpers ─────────────────────────────────────────────────────────────────

/// Generate a unique `KeyringEntryRef` for the given test name.
///
/// Uses nanosecond timestamp + the test name as the service so parallel tests
/// get distinct entries even with the same prefix.
fn unique_ref(test_name: &str) -> KeyringEntryRef {
    use std::time::{SystemTime, UNIX_EPOCH};
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    KeyringEntryRef::new(format!("stellar-agent-test-{test_name}-{ts}"), "default")
}

// ─── tests ───────────────────────────────────────────────────────────────────

/// 1. Happy path: store seed → look up → sign → verify.
#[tokio::test]
#[serial]
async fn happy_path_sign_and_verify() {
    keyring_mock::install().expect("mock store init");

    let seed = [0xAA_u8; 32];
    let entry_ref = unique_ref("happy");
    let expected_g = gstrkey_for_seed(seed);
    store_sstrkey(
        &entry_ref.service,
        &entry_ref.account,
        &sstrkey_for_seed(seed),
    );

    let handle = signer_from_keyring(&entry_ref, &expected_g)
        .await
        .expect("signer_from_keyring must succeed on valid entry");

    // public_key() must return the cached key without touching the keyring.
    let pk = handle.public_key();
    assert_eq!(pk.0, {
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&seed);
        signing_key.verifying_key().to_bytes()
    });

    // sign a known payload and verify the signature.
    let payload = crate::payload_fixtures::tx_payload(0x01);
    let sig_bytes = handle
        .sign_tx_payload(&payload)
        .await
        .expect("signing must succeed");
    assert_eq!(sig_bytes.len(), 64);

    let vk = ed25519_dalek::VerifyingKey::from_bytes(&pk.0).expect("valid verifying key");
    let sig = ed25519_dalek::Signature::from_bytes(&sig_bytes);
    vk.verify(payload.as_bytes(), &sig)
        .expect("signature must verify");
}

/// 2. Pubkey mismatch: stored seed does not match `expected_source_g`.
///    Must fail with `SignerKeyMismatch` BEFORE any signing.
#[tokio::test]
#[serial]
async fn pubkey_mismatch_returns_signer_key_mismatch() {
    keyring_mock::install().expect("mock store init");

    let seed = [0xBB_u8; 32];
    let entry_ref = unique_ref("mismatch");
    store_sstrkey(
        &entry_ref.service,
        &entry_ref.account,
        &sstrkey_for_seed(seed),
    );

    // Supply an expected G-strkey that is completely unrelated to the seed.
    let wrong_g = "GDUMMYDUMMYDUMMYDUMMYDUMMYDUMMYDUMMYDUMMYDUMMYDUMMYDUMMY";

    let result = signer_from_keyring(&entry_ref, wrong_g).await;
    assert!(result.is_err(), "mismatch must fail");
    let err = match result {
        Err(e) => e,
        Ok(_) => panic!("expected Err for key mismatch"),
    };
    assert_eq!(err.category(), ErrorCategory::Auth);
    assert_eq!(err.code(), "auth.signer_key_mismatch");
    // Verify the error surfaces the expected and got keys (both non-secret).
    if let WalletError::Auth(AuthError::SignerKeyMismatch { expected, got, .. }) = &err {
        assert_eq!(expected, wrong_g);
        assert_eq!(*got, gstrkey_for_seed(seed));
    } else {
        panic!("expected SignerKeyMismatch variant");
    }
}

/// 3. Missing entry: the keyring entry was never stored.
///    Must fail with `KeyringNotFound`.
#[tokio::test]
#[serial]
async fn missing_entry_returns_keyring_not_found() {
    keyring_mock::install().expect("mock store init");

    let entry_ref = unique_ref("missing");
    // Do NOT store anything in the keyring for this entry.

    let result = signer_from_keyring(
        &entry_ref,
        "GDUMMYDUMMYDUMMYDUMMYDUMMYDUMMYDUMMYDUMMYDUMMYDUMMYDUMMY",
    )
    .await;
    assert!(result.is_err(), "missing entry must fail");
    let err = match result {
        Err(e) => e,
        Ok(_) => panic!("expected Err for missing entry"),
    };
    assert_eq!(err.category(), ErrorCategory::Auth);
    assert_eq!(err.code(), "auth.keyring_not_found");
}

/// 4. Invalid S-strkey: garbage stored in the keyring.
///    Must fail with a specific KeyringNotFound error (corrupt entry).
#[tokio::test]
#[serial]
async fn invalid_sstrkey_in_keyring_returns_keyring_not_found() {
    keyring_mock::install().expect("mock store init");

    let entry_ref = unique_ref("invalid");
    store_sstrkey(
        &entry_ref.service,
        &entry_ref.account,
        "not-a-valid-s-strkey-garbage-value",
    );

    let result = signer_from_keyring(
        &entry_ref,
        "GDUMMYDUMMYDUMMYDUMMYDUMMYDUMMYDUMMYDUMMYDUMMYDUMMYDUMMY",
    )
    .await;
    assert!(result.is_err(), "invalid S-strkey must fail");
    let err = match result {
        Err(e) => e,
        Ok(_) => panic!("expected Err for invalid S-strkey"),
    };
    assert_eq!(err.category(), ErrorCategory::Auth);
    assert_eq!(err.code(), "auth.keyring_not_found");
    // Error message must NOT contain the garbage value that was stored.
    // `KeyringNotFound` carries fixed text and echoes neither service nor account.
    assert!(
        !err.message().contains("not-a-valid-s-strkey-garbage-value"),
        "error must not echo stored secret-position content"
    );
}

/// 5. Lazy-load timing: construct handle, delete the entry, then sign → error.
///    Proves that `sign_tx_payload` RE-LOADS the secret (lazy, not eager-cached).
#[tokio::test]
#[serial]
async fn lazy_load_delete_then_sign_returns_error() {
    keyring_mock::install().expect("mock store init");

    let seed = [0xCC_u8; 32];
    let entry_ref = unique_ref("lazy");
    let expected_g = gstrkey_for_seed(seed);
    store_sstrkey(
        &entry_ref.service,
        &entry_ref.account,
        &sstrkey_for_seed(seed),
    );

    // Construction checks the stored key before caching its public key.
    let handle = signer_from_keyring(&entry_ref, &expected_g)
        .await
        .expect("handle construction must succeed");

    // Delete the keyring entry AFTER handle construction.
    let entry = keyring_core::Entry::new(&entry_ref.service, &entry_ref.account)
        .expect("mock entry construction");
    entry
        .delete_credential()
        .expect("delete must succeed on mock store");

    // A missing-entry refusal checks that signing reloads the secret.
    let payload = crate::payload_fixtures::tx_payload(0xDD);
    let result = handle.sign_tx_payload(&payload).await;
    assert!(result.is_err(), "signing after entry deletion must fail");
    let err = match result {
        Err(e) => e,
        Ok(_) => panic!("expected Err after entry deletion"),
    };
    assert_eq!(err.category(), ErrorCategory::Auth);
    assert_eq!(err.code(), "auth.keyring_not_found");
}

/// Checks cleanup trait bounds and boxed bytes before drop.
#[test]
#[serial]
fn memory_residue_structural_contract() {
    // These bounds require cleanup support from the signing key and wrappers.
    const _: fn() = || {
        fn assert_zod<T: zeroize::ZeroizeOnDrop>() {}
        assert_zod::<ed25519_dalek::SigningKey>();
        // Also assert the Zeroizing wrappers used in the keyring path.
        assert_zod::<zeroize::Zeroizing<[u8; 32]>>();
        assert_zod::<zeroize::Zeroizing<String>>();
    };

    use zeroize::Zeroizing;
    let mut probe = Zeroizing::new([0xFFu8; 32]);
    *probe = [0x00u8; 32]; // mutate to confirm the wrapper is live
    drop(probe);

    use secrecy::{ExposeSecret, SecretBox};
    let heap = SecretBox::new(Box::new([0xABu8; 32]));
    // Use boolean equality + plain assert! so the failure message does NOT
    // echo secret bytes (assert_eq! prints left/right payloads on panic).
    let matches = heap.expose_secret() == &[0xABu8; 32];
    assert!(
        matches,
        "SecretBox::expose_secret() did not return expected bytes"
    );
    drop(heap);
}

/// Checks that a signing panic is caught and the stack sentinel drops.
///
/// Arms the `PANIC_AFTER_LOAD` hook inside `sign_payload_verifying_pubkey_checked`
/// (compiled only under the `test-hooks` Cargo feature) and calls
/// `KeyringSignHandle::sign_tx_payload` inside `std::panic::catch_unwind`.
///
/// A `DropSentinel` whose `Drop` impl increments `DROP_COUNTER` is placed
/// on the stack inside the catch_unwind closure.  After `catch_unwind` returns:
///
/// - The result is `Err` (panic propagated to the boundary).
/// - `DROP_COUNTER` is >= 2 (hook incremented once + sentinel incremented once).
///
/// # Runtime note
///
/// The synchronous test drives async signing with a single-threaded runtime's
/// `block_on` inside the `catch_unwind` closure.
///
/// Requires: `cargo test --features stellar-agent-network/test-hooks`.
/// The test is `#[cfg(feature = "test-hooks")]` and is absent without it.
#[cfg(feature = "test-hooks")]
#[test]
#[serial]
fn panic_unwinds_through_zeroizing_scope() {
    use std::sync::atomic::Ordering;
    use stellar_agent_network::keyring::{DROP_COUNTER, PANIC_AFTER_LOAD};

    // Build an explicit single-threaded runtime so we can call block_on inside
    // the catch_unwind closure without triggering "cannot block from async ctx".
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime build must succeed");

    keyring_mock::install().expect("mock store init");

    let seed = [0xDE_u8; 32];
    let entry_ref = unique_ref("panicb7");
    let expected_g = gstrkey_for_seed(seed);
    store_sstrkey(
        &entry_ref.service,
        &entry_ref.account,
        &sstrkey_for_seed(seed),
    );

    let handle = rt
        .block_on(signer_from_keyring(&entry_ref, &expected_g))
        .expect("handle construction must succeed");

    // Reset the counter before arming the hook.
    DROP_COUNTER.store(0, Ordering::SeqCst);
    PANIC_AFTER_LOAD.store(true, Ordering::SeqCst);

    // The sentinel records unwinding out of the closure that drives signing.
    struct DropSentinel;
    impl Drop for DropSentinel {
        fn drop(&mut self) {
            DROP_COUNTER.fetch_add(1, Ordering::SeqCst);
        }
    }

    let payload = crate::payload_fixtures::tx_payload(0xBE);
    // Enter the runtime context manually so block_on works inside catch_unwind.
    let _guard = rt.enter();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        // The sentinel is on the stack alongside the signing call.
        // When PANIC_AFTER_LOAD fires inside sign_payload_verifying_pubkey_checked,
        // the unwind drops the sentinel and all Zeroizing<T> bindings in scope.
        let _sentinel = DropSentinel;
        // sign_tx_payload is an async fn; we drive it synchronously here.
        // The panic fires inside sign_payload_verifying_pubkey_checked (after
        // drop(s_strkey), with seed_bytes live on the async stack).
        rt.block_on(handle.sign_tx_payload(&payload))
            .expect("unreachable — panic fires before Ok return");
    }));

    // Reset the hook immediately so sibling tests are not affected.
    PANIC_AFTER_LOAD.store(false, Ordering::SeqCst);

    // The closure must have panicked.
    assert!(result.is_err(), "sign_tx_payload must have panicked");

    // DROP_COUNTER >= 2: the hook fired once (inside sign_payload_verifying_pubkey_checked)
    // and the DropSentinel fired once during unwind.
    let count = DROP_COUNTER.load(Ordering::SeqCst);
    assert!(
        count >= 2,
        "DROP_COUNTER must be >= 2 after unwind (hook + sentinel); got {count}"
    );
}

/// 9. `public_key()` returns the correct key without re-loading from keyring.
///    Verifies the cached-pubkey contract.
#[tokio::test]
#[serial]
async fn public_key_is_cached_and_correct() {
    keyring_mock::install().expect("mock store init");

    let seed = [0x07_u8; 32];
    let entry_ref = unique_ref("pubkey");
    let expected_g = gstrkey_for_seed(seed);
    store_sstrkey(
        &entry_ref.service,
        &entry_ref.account,
        &sstrkey_for_seed(seed),
    );

    let handle = signer_from_keyring(&entry_ref, &expected_g)
        .await
        .expect("handle construction");

    let pk = handle.public_key();
    let pk_g = pk.to_string().to_string();
    assert_eq!(
        pk_g, expected_g,
        "cached pubkey must match expected_source_g"
    );

    // Delete the entry; public_key() must still work (it's cached).
    let entry =
        keyring_core::Entry::new(&entry_ref.service, &entry_ref.account).expect("mock entry");
    entry.delete_credential().expect("delete");

    let pk_after = handle.public_key();
    assert_eq!(
        pk_after.0, pk.0,
        "public_key() must return the same value after entry deletion (cached)"
    );
}

/// 10. Host-swap detection: construct handle, replace the keyring entry with a
///     different seed between construction and signing.  `sign_tx_payload` must
///     return `SignerKeyMismatch` because the freshly-loaded seed's pubkey no
///     longer matches the cached pubkey from construction.
#[tokio::test]
#[serial]
async fn host_swap_detected_as_signer_key_mismatch() {
    keyring_mock::install().expect("mock store init");

    let original_seed = [0x11_u8; 32];
    let entry_ref = unique_ref("hostswap");
    let expected_g = gstrkey_for_seed(original_seed);
    store_sstrkey(
        &entry_ref.service,
        &entry_ref.account,
        &sstrkey_for_seed(original_seed),
    );

    // Construction pins the original key for the later signing check.
    let handle = signer_from_keyring(&entry_ref, &expected_g)
        .await
        .expect("handle construction must succeed with original seed");

    // Simulate a host-swap: replace the keyring entry with a DIFFERENT seed.
    let swapped_seed = [0x22_u8; 32];
    let entry = keyring_core::Entry::new(&entry_ref.service, &entry_ref.account)
        .expect("mock entry construction");
    entry
        .set_password(&sstrkey_for_seed(swapped_seed))
        .expect("set_password must succeed for swap");

    // The reloaded seed differs from the cached public key, so signing must refuse.
    let payload = crate::payload_fixtures::tx_payload(0x33);
    let result = handle.sign_tx_payload(&payload).await;
    assert!(result.is_err(), "host-swap must be detected");
    let err = match result {
        Err(e) => e,
        Ok(_) => panic!("expected Err for host-swap scenario"),
    };
    assert_eq!(err.category(), ErrorCategory::Auth);
    assert_eq!(
        err.code(),
        "auth.signer_key_mismatch",
        "host-swap must produce SignerKeyMismatch, got: {err:?}"
    );
}
