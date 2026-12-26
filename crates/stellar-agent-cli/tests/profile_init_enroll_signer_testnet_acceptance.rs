//! Testnet acceptance: `stellar-agent profile init` -> `profile enroll-signer`
//! -> a real signing operation.
//!
//! This is the live, on-chain proof that the round trip is completable: a
//! profile written by `init` (whose
//! `mcp_signer_default.account` starts as the placeholder `"default"`, not a
//! G-strkey) can enroll a signer via `enroll-signer` and then sign and submit
//! a real transaction — driven as a subprocess against the real
//! `stellar-agent` binary (the CLI crate has no `[lib]` target, so it cannot
//! be exercised in-process — the `claim_testnet_acceptance.rs` precedent,
//! mirrored here per `pay_policy_v1_testnet_acceptance.rs`).
//!
//! # Fixture setup
//!
//! Parent and child processes share one owned, marked `STELLAR_AGENT_HOME`
//! and the explicitly selected acceptance store. The profile name is unique
//! per run (`profile-init-acceptance-<pid>-<unix_secs>-<n>`) so its keyring
//! coordinates remain distinct across concurrent runs.
//!
//! 1. A signer ed25519 keypair is generated in-process and Friendbot-funded
//!    (an existing, funded source account; the classic `ChangeTrust`
//!    operation used as the proof-of-signing step requires one).
//! 2. `stellar-agent profile init --profile <name> --network testnet --engine
//!    noop` is spawned. `noop` is used so the round trip does not also need
//!    the unrelated V1 owner-key and policy ceremony; `enroll-signer` (the
//!    command under test) is engine-agnostic. The run creates the audit,
//!    nonce and attestation keys and has no terminal, so it enrolls no signer.
//! 3. The written profile TOML is asserted to hold the placeholder
//!    `mcp_signer_default.account = "default"`, the value a profile carries
//!    before any signer is enrolled.
//! 4. `stellar-agent profile enroll-signer --profile <name> --secret-env
//!    <VAR>` is spawned with the signer's `S...` seed set only on that
//!    subprocess's environment. It writes the seed to the selected store and
//!    replaces the placeholder in the profile TOML by the derived G-strkey.
//! 5. `stellar-agent trustline --profile <name> --from <signer_g> --asset
//!    <code>:<issuer_g>` is spawned with NO secret-env flag against a
//!    Friendbot-funded issuer. It resolves the signer purely through the
//!    profile and the store coordinate `enroll-signer` populated, and passes
//!    the audit pre-flight with the key `init` created. A cheap classic
//!    `ChangeTrust` is used as the "tiny funded testnet signing operation".
//! 6. The profile's audit log is read back and asserted to contain a
//!    `value_action_pending` row for this trustline's redacted transaction
//!    hash. The row proves that the pending audit row the fail-closed
//!    pre-flight guards was written before the send.
//!
//! The refusal of a profile without an audit key is offline coverage of the
//! `cli` test binary.
//!
//! # Cleanup
//!
//! The keyring entries `init` and `enroll-signer` write are deleted by an RAII
//! guard that runs on every exit path (success, assertion failure, or early
//! return), so a panicking assertion never leaks an entry. The profile name is
//! unique per run in addition. The profile TOML and the audit log both live
//! inside the test's own `StateSandbox`, which removes its directory on drop.
//!
//! # Storage route
//!
//! The acceptance driver configures an encrypted headless store by default.
//! Platform selection requires the live feature and its exact permit, with
//! a functioning native store. Parent and children use the same selection.
//! Store registration failure fails the test.
//!
//! Gated behind `testnet-acceptance`:
//!
//! ```text
//! cargo test -p stellar-agent-cli --features testnet-acceptance \
//!   --test profile_init_enroll_signer_testnet_acceptance
//! ```

#![cfg(feature = "testnet-acceptance")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test-only; panics and unwraps are acceptable in testnet acceptance tests"
)]

#[path = "cli/acceptance_storage.rs"]
mod acceptance_storage;

use std::path::Path;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use rand_core::OsRng;
use stellar_agent_core::audit_log::log_path_sha256;
use stellar_agent_core::audit_log::schema::EventKind;
use stellar_agent_core::audit_log::test_helpers::verified_audit_entries_from_path;
use stellar_agent_core::audit_log::tip_anchor::AuditKeyringEntries;
use stellar_agent_core::profile::schema::{KeyringEntryRef, Profile, signer_identity_entry_ref};
use stellar_agent_network::{Asset, StellarRpcClient, fetch_account};
use zeroize::Zeroizing;

// ─────────────────────────────────────────────────────────────────────────────
// Constants
// ─────────────────────────────────────────────────────────────────────────────

const TESTNET_RPC_URL: &str = "https://soroban-testnet.stellar.org";
const TESTNET_FRIENDBOT_URL: &str = "https://friendbot.stellar.org";

/// Name of the env var the spawned `stellar-agent profile enroll-signer`
/// process reads the signer's S-strkey secret from. Set only on that
/// subprocess's environment, never the test-process environment.
const SIGNER_SECRET_ENV_VAR: &str = "PROFILE_INIT_ACCEPTANCE_SIGNER_SECRET";

/// The arbitrary, non-pinned, non-denylisted asset code used for the proof
/// ChangeTrust operation. 1-12 ASCII alphanumeric per the trustline resolver's
/// `validate_and_upper_code`; already uppercase so the raw-TOML/JSON
/// assertions below compare byte-for-byte against the resolver's canonical
/// output.
const PROOF_ASSET_CODE: &str = "ACCTPROOF";

/// Builds a profile name unique to this test run:
/// `profile-init-acceptance-<pid>-<unix_secs>-<n>`.
///
/// The profile TOML lives inside the test's own fresh tempdir and so cannot
/// collide across runs on its own, but the selected store coordinate
/// `enroll-signer` writes to (`stellar-agent-signer-<profile>` /
/// `<derived_g>`) is OS-global, not tempdir-scoped — the profile name must be
/// unique per run so repeated local runs (or a concurrent CI matrix) never
/// collide on the signer-service half of that coordinate.
fn unique_profile_name() -> String {
    stellar_agent_test_support::profile_fixtures::unique_profile_name("profile-init-acceptance")
}

// ─────────────────────────────────────────────────────────────────────────────
// Keypair / funding helpers (mirrors `pay_policy_v1_testnet_acceptance.rs`)
// ─────────────────────────────────────────────────────────────────────────────

fn fresh_keypair() -> (String, Zeroizing<[u8; 32]>) {
    let signing_key = SigningKey::from_bytes(&{
        let mut bytes = [0u8; 32];
        rand_core::RngCore::fill_bytes(&mut OsRng, &mut bytes);
        bytes
    });
    let g_strkey = stellar_strkey::ed25519::PublicKey(signing_key.verifying_key().to_bytes())
        .to_string()
        .to_string();
    (g_strkey, Zeroizing::new(signing_key.to_bytes()))
}

async fn fund_via_friendbot(g_strkey: &str) {
    let url = format!("{TESTNET_FRIENDBOT_URL}?addr={g_strkey}");
    stellar_agent_test_support::testnet_helpers::friendbot_fund(&url)
        .await
        .expect("Friendbot funds the account");
}

/// Polls RPC until the freshly-funded account is queryable, tolerating
/// Friendbot/RPC eventual consistency.
async fn wait_until_account_queryable(client: &StellarRpcClient, g_strkey: &str) {
    for _ in 0..30 {
        if fetch_account(client, g_strkey, &[]).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    panic!("funded account {g_strkey} did not become RPC-queryable in time");
}

// ─────────────────────────────────────────────────────────────────────────────
// Signer keyring cleanup guard
// ─────────────────────────────────────────────────────────────────────────────

/// RAII guard that deletes every keyring entry this test writes, on drop
/// (success, assertion panic, or early return alike), so a failed test run
/// never leaves an entry in the selected store, in addition to
/// [`unique_profile_name`]'s per-run namespacing.
///
/// Every coordinate follows from the profile name and the signer address, so
/// the guard is built before `init` runs and also covers a failed `init`. The
/// audit coordinates depend on the active `STELLAR_AGENT_HOME`. Deleting an
/// entry that does not exist is a harmless no-op.
struct KeyringCleanupGuard(Vec<KeyringEntryRef>);

impl KeyringCleanupGuard {
    fn new(name: &str, signer_g: &str) -> Self {
        let mut signer = KeyringEntryRef::default_signer(name);
        let nonce = KeyringEntryRef::default_nonce(name);
        let profile = Profile::builder_testnet_named(
            name,
            &signer.service,
            &signer.account,
            &nonce.service,
            &nonce.account,
        )
        .build();
        signer.account = signer_g.to_owned();
        let audit = AuditKeyringEntries::for_path_digest(
            &profile.audit_log_hash_chain_key_id,
            &log_path_sha256(&profile.audit_log_path),
        );
        Self(vec![
            signer_identity_entry_ref(&signer),
            signer,
            profile.audit_log_hash_chain_key_id,
            KeyringEntryRef::default_audit_binding(name),
            audit.tip_anchor,
            audit.reanchor_counter,
            audit.outbox_state,
            audit.carrier_record,
            nonce,
            profile.attestation_key_id,
        ])
    }
}

impl Drop for KeyringCleanupGuard {
    fn drop(&mut self) {
        // Best-effort: a delete failure here must not mask the test's own
        // pass/fail outcome (Drop cannot propagate an error), and a leftover
        // entry from a rare delete failure is harmless: the per-run unique
        // profile name means it never collides with another run's coordinate.
        for coordinate in &self.0 {
            if let Ok(entry) = keyring_core::Entry::new(&coordinate.service, &coordinate.account) {
                let _ = entry.delete_credential();
            }
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Subprocess invocation helpers
// ─────────────────────────────────────────────────────────────────────────────

/// Spawns `stellar-agent profile init` with `STELLAR_AGENT_HOME` set on the
/// child process only, and returns the parsed JSON envelope.
fn run_profile_init(home: &Path, profile: &str) -> serde_json::Value {
    let bin_path = env!("CARGO_BIN_EXE_stellar-agent");
    stellar_agent_test_support::sandbox::mark_sandbox(home).expect("mark fixture directory");
    let output = acceptance_storage::command(bin_path, home, None)
        .args([
            "profile",
            "init",
            "--profile",
            profile,
            "--network",
            "testnet",
            "--engine",
            "noop",
        ])
        .env("STELLAR_AGENT_HOME", home)
        .output()
        .expect("stellar-agent profile init subprocess must spawn");

    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let exit_code = output
        .status
        .code()
        .unwrap_or_else(|| panic!("profile init must exit with a status code; stderr={stderr}"));
    assert_eq!(
        exit_code, 0,
        "profile init must succeed on a clean directory; stdout={stdout} stderr={stderr}"
    );
    serde_json::from_str(stdout.trim())
        .unwrap_or_else(|e| panic!("profile init stdout must be valid JSON ({e}): {stdout}"))
}

/// Spawns `stellar-agent profile enroll-signer` with the signer's S-strkey set
/// only on the child process's environment, and returns the parsed JSON
/// envelope.
fn run_enroll_signer(home: &Path, profile: &str, s_strkey: &str) -> serde_json::Value {
    let bin_path = env!("CARGO_BIN_EXE_stellar-agent");
    stellar_agent_test_support::sandbox::mark_sandbox(home).expect("mark fixture directory");
    let output = acceptance_storage::command(bin_path, home, None)
        .args([
            "profile",
            "enroll-signer",
            "--profile",
            profile,
            "--secret-env",
            SIGNER_SECRET_ENV_VAR,
        ])
        .env(SIGNER_SECRET_ENV_VAR, s_strkey)
        .env("STELLAR_AGENT_HOME", home)
        .output()
        .expect("stellar-agent profile enroll-signer subprocess must spawn");

    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let exit_code = output.status.code().unwrap_or_else(|| {
        panic!("profile enroll-signer must exit with a status code; stderr={stderr}")
    });
    assert_eq!(
        exit_code, 0,
        "enroll-signer must succeed against a placeholder account; stdout={stdout} stderr={stderr}"
    );
    serde_json::from_str(stdout.trim()).unwrap_or_else(|e| {
        panic!("profile enroll-signer stdout must be valid JSON ({e}): {stdout}")
    })
}

/// Spawns `stellar-agent trustline` with NO secret-env flag — it must resolve
/// its signer purely through the profile's (just-enrolled) keyring
/// coordinate — and returns `(exit_code, stdout_json_envelope)`.
///
/// The trustline command prints exactly one JSON envelope on stdout; a run
/// that reaches the preview carries it at `data.preview` on success and at
/// `error.details.preview` on a later failure.
fn run_trustline(
    home: &Path,
    profile: &str,
    from_g: &str,
    asset: &str,
) -> (i32, serde_json::Value) {
    let bin_path = env!("CARGO_BIN_EXE_stellar-agent");
    stellar_agent_test_support::sandbox::mark_sandbox(home).expect("mark fixture directory");
    let output = acceptance_storage::command(bin_path, home, None)
        .args([
            "trustline",
            "--profile",
            profile,
            "--from",
            from_g,
            "--asset",
            asset,
        ])
        .env("STELLAR_AGENT_HOME", home)
        .output()
        .expect("stellar-agent trustline subprocess must spawn");

    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();

    let mut documents =
        serde_json::Deserializer::from_str(&stdout).into_iter::<serde_json::Value>();
    let envelope = documents
        .next()
        .unwrap_or_else(|| panic!("stdout must hold a JSON envelope; stderr={stderr}"))
        .unwrap_or_else(|e| panic!("stdout must be valid JSON ({e}): {stdout}"));
    assert!(
        documents.next().is_none(),
        "stdout must hold exactly one JSON envelope: {stdout}"
    );

    let exit_code = output
        .status
        .code()
        .unwrap_or_else(|| panic!("process must exit with a status code; stderr={stderr}"));
    (exit_code, envelope)
}

// ─────────────────────────────────────────────────────────────────────────────
// Test
// ─────────────────────────────────────────────────────────────────────────────

/// `profile init` -> `profile enroll-signer` -> a real signing operation: the
/// full round trip a profile written by `init` must support end to end.
#[tokio::test]
#[serial_test::serial]
async fn profile_init_then_enroll_signer_enables_a_real_signing_operation() {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("storage sandbox");
    let _storage_home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
    // Parent key reads and child key writes share this owned home and the
    // explicitly selected acceptance backend. Native access needs its permit.
    acceptance_storage::dispatch(stellar_agent_network::init_platform_keyring_store, || {
        #[cfg(feature = "live-platform-keyring")]
        {
            use stellar_agent_network::keyring::live::{
                LivePlatformKeyring, init_platform_keyring_store_live,
            };
            init_platform_keyring_store_live(
                LivePlatformKeyring::acknowledge_real_platform_keyring(),
            )
        }
        #[cfg(not(feature = "live-platform-keyring"))]
        unreachable!("selection requires the native feature")
    })
    .expect("selected acceptance store");

    let profile_name = unique_profile_name();

    // ── Fixture: a funded testnet signer account ──────────────────────────────
    let (signer_g, signer_seed) = fresh_keypair();
    fund_via_friendbot(&signer_g).await;
    let client = StellarRpcClient::new(TESTNET_RPC_URL).expect("RPC client");
    wait_until_account_queryable(&client, &signer_g).await;

    let signer_s_strkey: String =
        stellar_strkey::ed25519::PrivateKey::from_payload(signer_seed.as_ref())
            .expect("32-byte seed encodes as S-strkey")
            .as_unredacted()
            .to_string()
            .as_str()
            .to_owned();

    // ── Step 1: `profile init` via the production binary ─────────────────────
    let _keyring_cleanup_guard = KeyringCleanupGuard::new(&profile_name, &signer_g);
    let init_envelope = run_profile_init(home.path(), &profile_name);
    assert_eq!(
        init_envelope["ok"].as_bool(),
        Some(true),
        "profile init envelope must be ok=true: {init_envelope}"
    );
    assert_eq!(
        init_envelope["data"]["engine"].as_str(),
        Some("noop"),
        "profile init must honour --engine noop: {init_envelope}"
    );

    let profile_path = home
        .path()
        .join("profiles")
        .join(format!("{profile_name}.toml"));
    assert!(
        profile_path.exists(),
        "profile init must write the profile file under STELLAR_AGENT_HOME"
    );
    let raw_before_enroll = std::fs::read_to_string(&profile_path).unwrap();
    let profile: Profile =
        toml::from_str(&raw_before_enroll).expect("the profile `init` writes must parse");
    assert_eq!(
        profile.mcp_signer_default.account, "default",
        "mcp_signer_default.account must start as the placeholder \"default\": \
         {raw_before_enroll}"
    );

    // ── Step 2: `profile enroll-signer` via the production binary ────────────
    let enroll_envelope = run_enroll_signer(home.path(), &profile_name, &signer_s_strkey);
    assert_eq!(
        enroll_envelope["ok"].as_bool(),
        Some(true),
        "enroll-signer envelope must be ok=true: {enroll_envelope}"
    );
    assert_eq!(
        enroll_envelope["data"]["account_populated"].as_bool(),
        Some(true),
        "enroll-signer must report it populated the placeholder account: {enroll_envelope}"
    );
    assert_eq!(
        enroll_envelope["data"]["public_address"].as_str(),
        Some(signer_g.as_str()),
        "enroll-signer must report the derived signer address: {enroll_envelope}"
    );

    // enroll-signer replaced the placeholder in the profile TOML by the
    // derived G-strkey.
    let raw_after_enroll = std::fs::read_to_string(&profile_path).unwrap();
    assert!(
        raw_after_enroll.contains(&format!("account = \"{signer_g}\"")),
        "enroll-signer must persist the derived G-strkey into the profile TOML: \
         {raw_after_enroll}"
    );

    // ── Step 3: prove the enrolled signer resolves — a real signing operation ─
    // The issuer account must exist on-chain: the trustline command's
    // fail-closed clawback gate fetches the issuer's account flags and
    // refuses when the fetch fails, so an unfunded issuer cannot be used.
    let (issuer_g, _issuer_seed_unused) = fresh_keypair();
    fund_via_friendbot(&issuer_g).await;
    wait_until_account_queryable(&client, &issuer_g).await;
    let asset_arg = format!("{PROOF_ASSET_CODE}:{issuer_g}");

    let (exit_code, trustline_envelope) =
        run_trustline(home.path(), &profile_name, &signer_g, &asset_arg);
    assert_eq!(
        exit_code, 0,
        "trustline must succeed once the signer is enrolled: {trustline_envelope}"
    );
    assert_eq!(
        trustline_envelope["ok"].as_bool(),
        Some(true),
        "trustline envelope must be ok=true: {trustline_envelope}"
    );
    assert_eq!(
        trustline_envelope["data"]["preview"]["issuer"].as_str(),
        Some(issuer_g.as_str()),
        "the result must carry the typed preview: {trustline_envelope}"
    );
    let tx_hash = trustline_envelope["data"]["tx_hash"]
        .as_str()
        .expect("trustline result must carry a tx_hash");
    assert_eq!(tx_hash.len(), 64, "tx_hash must be a 32-byte hex digest");

    // ── On-chain proof: the trustline now appears in the account's balances ──
    let asset = Asset::from_code_and_issuer(PROOF_ASSET_CODE, &issuer_g)
        .expect("valid code+issuer must build an Asset");
    let account_after = fetch_account(&client, &signer_g, std::slice::from_ref(&asset))
        .await
        .expect("account fetch (with the trustline asset) must succeed after ChangeTrust");
    assert!(
        account_after
            .balances
            .iter()
            .any(|b| b.asset.code.as_deref() == Some(PROOF_ASSET_CODE)
                && b.asset.issuer.as_deref() == Some(issuer_g.as_str())),
        "the account must now carry a trustline balance for {PROOF_ASSET_CODE}:{issuer_g}: {:?}",
        account_after.balances
    );

    // The pending row retains the submission identity. The fail-closed
    // pre-flight guards exactly this row.
    let audit_entries = verified_audit_entries_from_path(&profile.audit_log_path);
    assert!(
        audit_entries
            .iter()
            .all(|entry| !matches!(entry.event_kind, EventKind::ValueActionSubmitted { .. }))
    );
    let redacted_tx_hash = stellar_agent_network::submit::redact_tx_hash(tx_hash);
    let found_row = audit_entries.iter().any(|entry| {
        entry.tool == "stellar_trustline"
            && matches!(
                &entry.event_kind,
                EventKind::ValueActionPending {
                    transaction_hash_redacted,
                    ..
                } if transaction_hash_redacted == &redacted_tx_hash
            )
    });
    assert!(
        found_row,
        "the audit log at {} must contain a value_action_pending row for \
         stellar_trustline with transaction_hash_redacted {redacted_tx_hash}: {audit_entries:?}",
        profile.audit_log_path.display()
    );
}
