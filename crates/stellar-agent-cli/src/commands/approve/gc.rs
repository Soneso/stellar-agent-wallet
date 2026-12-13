//! `stellar-agent approve gc` — garbage-collect expired pending approvals.
//!
//! Opens the pending-approvals store for the specified (or default) profile
//! and collects expired pending, attested and rejected payloads without evidence.
//! Consumed tombstones require independent durable evidence, also after expiry.
//! With `--include-consumed` it also collects proven consumption before expiry.
//! Each payload counts once.
//!
//! Receipts, protected spent records and payment authorization state retain
//! replay protection independently of the pending file. On standard testnet,
//! the protected time floor at or past the expiry of a consumed x402 payment,
//! rule, payment or trustline approval is evidence only when authenticated
//! inspection finds no retained protected origin or entry evidence.
//! Consumed tombstones without such evidence remain.
//!
//! # Output (JSON envelope)
//!
//! On success:
//!
//! ```json
//! {
//!   "ok": true,
//!   "data": {
//!     "profile": "default",
//!     "evicted_count": 3
//!   },
//!   "request_id": "..."
//! }
//! ```
//!
//! # Exit codes
//!
//! - `0` on success (zero or more entries evicted).
//! - `1` when the store cannot be opened (I/O error, locked, no approval dir).
//!
//! Part of the wallet-owned approval spine — `approve gc` subcommand.

use clap::Args;
use serde::Serialize;

use stellar_agent_core::approval::{
    DEFAULT_RETRY_ATTEMPTS, DEFAULT_RETRY_BACKOFF, open_with_retry,
};
use stellar_agent_core::envelope::Envelope;
use stellar_agent_core::error::{ApprovalFailure, ValidationError, WalletError};
use stellar_agent_core::timefmt;

use crate::common::{render, resolve_profile_name, validate_path_component_ascii_safe};

/// Arguments for `stellar-agent approve gc`.
///
/// # Examples
///
/// ```text
/// stellar-agent approve gc
/// stellar-agent approve gc --profile myprofile
/// stellar-agent approve gc --profile myprofile --include-consumed
/// ```
#[derive(Debug, Args)]
#[non_exhaustive]
pub struct GcArgs {
    /// Profile name (default: `"default"` or `STELLAR_AGENT_PROFILE` env var).
    #[arg(long = "profile", value_name = "NAME")]
    pub profile: Option<String>,

    /// Also collect consumed payloads with durable evidence before their TTL elapses.
    #[arg(long = "include-consumed")]
    pub include_consumed: bool,
}

/// Success payload for the `approve gc` JSON envelope.
#[derive(Debug, Serialize)]
struct GcData {
    /// Saved profile for which GC was performed; absent when the name
    /// resolves to no saved profile.
    #[serde(skip_serializing_if = "Option::is_none")]
    profile: Option<String>,
    /// Number of collected payloads; consumed tombstones require evidence:
    /// expired ones, and with `--include-consumed` also consumed ones, each once.
    evicted_count: usize,
}

/// Runs `stellar-agent approve gc`.
///
/// Collects expired pending, attested and rejected payloads without evidence, and
/// consumed payloads with that evidence when `include_consumed` is set.
/// Returns `0` on success, `1` if the store cannot be opened.
///
/// # Errors
///
/// Never returns `Err` — errors are captured into the exit code and JSON
/// envelope.
///
/// # Panics
///
/// Never panics.
pub async fn run(args: GcArgs) -> i32 {
    // ── 1. Resolve profile name ───────────────────────────────────────────────
    let profile_name = resolve_profile_name(args.profile.as_deref()).name;

    // The name becomes a path component below without passing through the
    // loader, so it is validated here: these two commands build the approval
    // path directly and would otherwise write outside the data root.
    if let Err(reason) = validate_path_component_ascii_safe(&profile_name) {
        let err = WalletError::Validation(ValidationError::ConfigInvalid {
            component: "profile",
            reason: format!("the profile name is not a valid profile name: {reason}"),
        });
        render::render_json(&Envelope::<()>::err(&err));
        return 1;
    }

    // ── 2. Resolve store path ─────────────────────────────────────────────────
    let store_path = match super::common::approval_store_dir() {
        Ok(dir) => dir.join(format!("{profile_name}.toml")),
        Err(err) => {
            render::render_json(&Envelope::<()>::err(&err));
            return 1;
        }
    };

    // ── 3. Open the store ─────────────────────────────────────────────────────
    let mut store =
        match open_with_retry(&store_path, DEFAULT_RETRY_ATTEMPTS, DEFAULT_RETRY_BACKOFF) {
            Ok(s) => s,
            Err(e) => {
                let err = super::common::approval_store_open_error(&e);
                render::render_json(&Envelope::<()>::err(&err));
                return 1;
            }
        };

    // ── 4. Compute current time ───────────────────────────────────────────────
    let now_ms = match approval_gc_now_unix_ms() {
        Ok(n) => n,
        Err(e) => {
            render::render_json(&Envelope::<()>::err(&e));
            return 1;
        }
    };

    // ── 5. GC expired (and, when asked, consumed) entries ────────────────────
    add_protected_evidence(&mut store, &profile_name);
    let collected = if args.include_consumed {
        store.gc_expired_and_consumed(now_ms)
    } else {
        store.gc_expired(now_ms)
    };
    let evicted_count = match collected {
        Ok(n) => n,
        Err(e) => {
            let err = WalletError::Approval(ApprovalFailure::GcFailed {
                detail: format!("{e}"),
            });
            render::render_json(&Envelope::<()>::err(&err));
            return 1;
        }
    };

    // ── 6. Emit success envelope ──────────────────────────────────────────────
    tracing::debug!(evicted = evicted_count, "approval gc completed");
    render::render_json(&Envelope::ok(GcData {
        profile: super::common::saved_profile_name(profile_name),
        evicted_count,
    }));
    0
}

/// Reads independent evidence. Unavailable evidence retains its payloads.
fn add_protected_evidence(
    store: &mut stellar_agent_core::approval::PendingApprovalStore,
    name: &str,
) {
    use stellar_agent_core::approval::{
        RuleApprovalSpentStore, SpentSet, approval_nonce_spent_marker,
    };
    use stellar_agent_network::keyring::{
        KeyringRuleApprovalSpentStore, init_platform_keyring_store,
    };
    use stellar_agent_network::policy_state::{PersistedWindowStore, approvals::ApprovalStatus};

    let Ok(profile) =
        crate::common::profile_access::load_profile_reconciled(&resolve_profile_name(Some(name)))
    else {
        return;
    };
    if init_platform_keyring_store().is_err() {
        return;
    }
    let spent = KeyringRuleApprovalSpentStore::new(&profile.attestation_key_id)
        .load()
        .and_then(|value| SpentSet::parse(value.as_deref()))
        .ok();
    let windows = PersistedWindowStore::for_profile(name);
    let mpp = stellar_agent_mpp::MppAuthorizationStore::open_for_read(
        name,
        &profile,
        stellar_agent_core::audit_log::BindingCheck::Enforce,
    )
    .ok()
    .flatten();
    let durable = ApprovalStatus::new(&windows, &profile)
        .states_by_nonce()
        .ok();
    let origins: std::collections::BTreeMap<_, _> = store
        .snapshot(0)
        .into_iter()
        .map(|entry| {
            let origin = store.recovery_requirements(&entry.approval_nonce);
            (entry.approval_nonce, origin)
        })
        .collect();
    let mpp_nonces = mpp
        .as_ref()
        .and_then(|store| store.states_by_approval_nonce().ok())
        .unwrap_or_default();
    let floor = spent
        .as_ref()
        .filter(|_| !profile.protection_requirements().is_protected() && durable.is_some());
    store.allow_collection_with(|entry| {
        let nonce = &entry.approval_nonce;
        let marker = approval_nonce_spent_marker(name, profile.chain_id.caip2_str(), nonce);
        spent.as_ref().is_some_and(|spent| spent.contains(&marker))
            || (durable
                .as_ref()
                .is_some_and(|states| !states.contains_key(nonce))
                && origins.get(nonce).is_some_and(|origin| {
                    matches!(origin, Ok(None))
                        || matches!(origin, Ok(Some(scope)) if !scope.is_protected())
                })
                && !stellar_agent_approval_ui::decision::has_protected_consent_evidence(entry)
                && floor.is_some_and(|spent| floor_refuses_replay(entry, spent)))
    });
    allow_completed_authorizations(store, &durable.unwrap_or_default(), &mpp_nonces);
}

/// Whether `entry` is a consumed tombstone whose payload every standard-testnet
/// consumer refuses: its kind is one whose consumers refuse an expiry at or
/// below the protected time floor, and its expiry lies there. The floor never
/// moves back, so a restored copy of the payload stays refused.
fn floor_refuses_replay(
    entry: &stellar_agent_core::approval::PendingApproval,
    spent: &stellar_agent_core::approval::SpentSet,
) -> bool {
    const FLOOR_REFUSED_KINDS: [&str; 4] = [
        "X402Payment",
        "RuleProposalSimulated",
        "PaymentSimulated",
        "TrustlineSimulated",
    ];
    matches!(
        &entry.kind,
        stellar_agent_core::approval::ApprovalKind::Consumed { original_kind_name, .. }
            if FLOOR_REFUSED_KINDS.contains(&original_kind_name.as_str())
    ) && spent.lapsed(entry.expires_at_unix_ms)
}

fn allow_completed_authorizations(
    store: &mut stellar_agent_core::approval::PendingApprovalStore,
    protected: &std::collections::BTreeMap<
        String,
        stellar_agent_network::policy_state::approvals::ApprovalState,
    >,
    mpp: &std::collections::BTreeMap<String, stellar_agent_mpp::AuthorizationStatus>,
) {
    use stellar_agent_mpp::AuthorizationStatus;
    use stellar_agent_network::policy_state::approvals::ApprovalState;
    store.allow_collection_with(|entry| {
        protected.get(&entry.approval_nonce) == Some(&ApprovalState::Consumed)
            || matches!(
                mpp.get(&entry.approval_nonce),
                Some(
                    AuthorizationStatus::Authorized
                        | AuthorizationStatus::AuthorizedWithheld
                        | AuthorizationStatus::ReceiptObserved
                        | AuthorizationStatus::Settled
                )
            )
    });
}

// ─────────────────────────────────────────────────────────────────────────────
// Private helpers
// ─────────────────────────────────────────────────────────────────────────────

/// Returns current Unix time in milliseconds for approval GC.
fn approval_gc_now_unix_ms() -> Result<u64, WalletError> {
    timefmt::now_unix_ms().map_err(|e| {
        WalletError::Approval(ApprovalFailure::ClockError {
            detail: format!("system clock error: {e}"),
        })
    })
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use serial_test::serial;
    use stellar_agent_core::approval::process_uid_for_attestation;
    use stellar_agent_core::approval::{DEFAULT_TTL_MS, PendingApproval, PendingApprovalStore};
    use stellar_agent_core::profile::schema::default_approval_dir;
    use stellar_agent_test_support::StellarAgentHomeGuard;
    use tempfile::TempDir;

    use super::*;

    use stellar_agent_mpp::AuthorizationStatus;
    use stellar_agent_network::policy_state::approvals::ApprovalState;

    async fn mainnet_join_case(state: ApprovalState, collect: bool) {
        use stellar_agent_core::profile::caip2::Caip2;
        for (chain, disabled) in [
            (Caip2::Mainnet, false),
            (Caip2::Testnet, false),
            (Caip2::Testnet, true),
        ] {
            durable_join_case(state, collect, chain, disabled).await;
        }
    }

    async fn durable_join_case(
        state: ApprovalState,
        collect: bool,
        chain: stellar_agent_core::profile::caip2::Caip2,
        disabled: bool,
    ) {
        use stellar_agent_network::policy_state::{ApprovalRecorder, OperationAudit};
        struct Rows;
        impl OperationAudit for Rows {
            fn append(
                &mut self,
                _: stellar_agent_core::audit_log::AuditEntry,
            ) -> Result<(), String> {
                Ok(())
            }
        }
        let mut fixture = super::super::revoke::tests::Fixture::from_core_of(
            stellar_agent_core::approval::mainnet_fixtures::MainnetConsentFixture::on_chain(
                "gc-durable-origin",
                chain,
            ),
            stellar_agent_core::approval::witness::ApprovedKind::Payment,
        );
        fixture.consent();
        match state {
            ApprovalState::Pending => {}
            ApprovalState::Consumed => {
                fixture
                    .store
                    .mint_authorization(fixture.core.profile(), &fixture.mint())
                    .unwrap();
            }
            ApprovalState::Revoked => {
                ApprovalRecorder::new(&fixture.store, fixture.core.profile(), &mut Rows, "gc")
                    .revoke(fixture.view().record.id)
                    .unwrap();
            }
        }
        assert_eq!(fixture.view().record.state, state);
        if disabled {
            let mut encoded = serde_json::to_value(fixture.core.profile()).unwrap();
            encoded["protections"] = serde_json::json!("standard");
            encoded["version"] = serde_json::json!(2);
            stellar_agent_core::profile::loader::save(
                fixture.core.name(),
                &serde_json::from_value(encoded).unwrap(),
            )
            .unwrap();
        }
        let path = fixture.core.store_path();
        let nonce = &fixture.entry.approval_nonce;
        {
            let mut inbox = PendingApprovalStore::open(path.clone()).unwrap();
            inbox
                .consume(
                    nonce,
                    &"ab".repeat(32),
                    stellar_agent_core::approval::ConsumedOutcome::Unknown,
                )
                .unwrap();
        }
        assert_eq!(
            run(GcArgs {
                profile: Some(fixture.core.name().to_owned()),
                include_consumed: true,
            })
            .await,
            0
        );
        assert_eq!(
            PendingApprovalStore::open(path)
                .unwrap()
                .get(nonce)
                .is_none(),
            collect
        );
    }

    macro_rules! mainnet_join {
        ($name:ident, $state:ident, $collect:expr) => {
            #[tokio::test]
            #[serial_test::serial(mainnet_clock)]
            #[serial]
            async fn $name() {
                mainnet_join_case(ApprovalState::$state, $collect).await;
            }
        };
    }
    mainnet_join!(join_mainnet_pending, Pending, false);
    mainnet_join!(join_mainnet_consumed, Consumed, true);
    mainnet_join!(join_mainnet_revoked, Revoked, false);

    async fn mpp_join_case(status: AuthorizationStatus, collect: bool) {
        let entry = make_entry(DEFAULT_TTL_MS);
        let nonce = entry.approval_nonce.clone();
        let _fixture = crate::commands::mpp::tests::gc_authorization_fixture(status, &nonce).await;
        let path = default_approval_dir().unwrap().join("gc-mpp.toml");
        {
            let mut store = PendingApprovalStore::open(path.clone()).unwrap();
            store
                .insert(entry, approval_gc_now_unix_ms().unwrap())
                .unwrap();
            store
                .consume(
                    &nonce,
                    &"ab".repeat(32),
                    stellar_agent_core::approval::ConsumedOutcome::Unknown,
                )
                .unwrap();
        }
        assert_eq!(
            run(GcArgs {
                profile: Some("gc-mpp".to_owned()),
                include_consumed: true,
            })
            .await,
            0
        );
        assert_eq!(
            PendingApprovalStore::open(path)
                .unwrap()
                .get(&nonce)
                .is_none(),
            collect
        );
    }

    macro_rules! mpp_join {
        ($name:ident, $state:ident, $collect:expr) => {
            #[tokio::test]
            #[serial]
            async fn $name() {
                mpp_join_case(AuthorizationStatus::$state, $collect).await;
            }
        };
    }
    mpp_join!(join_mpp_prepared, Prepared, false);
    mpp_join!(join_mpp_pending, ApprovalPending, false);
    mpp_join!(join_mpp_ready, Ready, false);
    mpp_join!(join_mpp_authorizing, Authorizing, false);
    mpp_join!(join_mpp_delivery_pending, DeliveryPending, false);
    mpp_join!(join_mpp_authorized, Authorized, true);
    mpp_join!(join_mpp_withheld, AuthorizedWithheld, true);
    mpp_join!(join_mpp_receipt, ReceiptObserved, true);
    mpp_join!(join_mpp_settled, Settled, true);
    mpp_join!(join_mpp_failed, Failed, false);
    mpp_join!(join_mpp_refused, Refused, false);
    mpp_join!(join_mpp_expired, ExpiredUnresolved, false);
    mpp_join!(join_mpp_indeterminate, Indeterminate, false);

    // ── Helpers ──────────────────────────────────────────────────────────────

    fn make_entry(ttl_ms: u64) -> PendingApproval {
        PendingApproval::new_payment_pending(
            "b64xdr".to_owned(),
            b"fake-xdr-bytes",
            "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF".to_owned(),
            1_000_000,
            "XLM".to_owned(),
            None,
            100,
            12345,
            process_uid_for_attestation().expect("UID available on test host"),
            ttl_ms,
        )
        .unwrap()
    }

    fn open_store_at(path: &std::path::Path) -> PendingApprovalStore {
        PendingApprovalStore::open(path.to_path_buf()).unwrap()
    }

    // `approval_store_open_error` now lives in `common.rs` and is tested there.

    // ── gc_evicts_expired_only (store-layer test) ─────────────────────────────

    #[test]
    #[serial]
    fn gc_evicts_expired_only() {
        let dir = TempDir::new().unwrap();
        let path = dir
            .path()
            .join("__stellar_agent_approve_test_gc_evict.toml");
        let mut store = open_store_at(&path);

        // Insert one long-lived entry and one immediately-expiring entry.
        let live = make_entry(DEFAULT_TTL_MS);
        let live_nonce = live.approval_nonce.clone();
        let now_ms = approval_gc_now_unix_ms().unwrap();
        store.insert(live, now_ms).unwrap();

        let dead = make_entry(1); // TTL=1ms
        let dead_nonce = dead.approval_nonce.clone();
        store.insert(dead, now_ms).unwrap();

        // Wait for the TTL-1ms entry to expire.
        std::thread::sleep(std::time::Duration::from_millis(5));

        let now = approval_gc_now_unix_ms().unwrap();
        let removed = store.gc_expired(now).unwrap();
        assert_eq!(removed, 1, "only the expired entry should be evicted");
        assert!(store.get(&live_nonce).is_some(), "live entry must survive");
        assert!(store.get(&dead_nonce).is_none(), "dead entry must be gone");
    }

    // ── gc run: non-existent profile creates empty store ─────────────────────

    #[tokio::test]
    #[serial]
    async fn gc_nonexistent_profile_creates_store_and_exits_0() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home_guard = StellarAgentHomeGuard::new(home.path());
        assert_eq!(
            default_approval_dir().unwrap(),
            home.path().join("approvals")
        );
        // When the profile store does not exist yet, open() creates it (empty).
        // GC on an empty store evicts 0 entries and returns exit 0.
        let args = GcArgs {
            profile: Some("__stellar_agent_approve_test_gc_empty".to_owned()),
            include_consumed: false,
        };
        let code = run(args).await;
        assert_eq!(code, 0, "gc on an empty store must succeed");
    }

    // ── Full gc run against a real temp dir (via custom approval dir) ─────────
    //
    // We test the gc contract at the store layer above (gc_evicts_expired_only).
    // The run() integration test here verifies the JSON output path.

    #[tokio::test]
    #[serial]
    async fn gc_run_collects_expired_payloads_without_evidence() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home_guard = StellarAgentHomeGuard::new(home.path());
        let dir = default_approval_dir().unwrap();
        assert_eq!(dir, home.path().join("approvals"));

        let profile = "__stellar_agent_approve_test_gc_run";
        let path = dir.join(format!("{profile}.toml"));

        {
            let mut store = PendingApprovalStore::open(path.clone()).unwrap();
            let now_ms = approval_gc_now_unix_ms().unwrap();
            store.insert(make_entry(1), now_ms).unwrap(); // will expire
            store.insert(make_entry(DEFAULT_TTL_MS), now_ms).unwrap(); // stays
        } // lock released

        std::thread::sleep(std::time::Duration::from_millis(5));

        let args = GcArgs {
            profile: Some(profile.to_owned()),
            include_consumed: false,
        };
        let code = run(args).await;
        assert_eq!(code, 0, "gc run must exit 0 when store is accessible");

        // Expiry collects an unconsumed payload without evidence.
        let store = PendingApprovalStore::open(path).unwrap();
        assert_eq!(store.len(), 1);
        drop(store);
    }

    // ── --include-consumed selects the combined collection ───────────────────

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn protected_nonce_evidence_collects_only_its_bound_payload() {
        use stellar_agent_core::approval::{
            ConsumedOutcome, RuleApprovalSpentStore, SpentSet, approval_nonce_spent_marker,
        };
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = StellarAgentHomeGuard::new(home.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let name = "gc-protected";
        let profile = stellar_agent_core::profile::Profile::builder_testnet("gc", "gc", "gc", "gc")
            .with_profile_name(name)
            .build();
        stellar_agent_core::profile::loader::save(name, &profile).unwrap();
        let path = default_approval_dir().unwrap().join(format!("{name}.toml"));
        let entry = make_entry(DEFAULT_TTL_MS);
        let nonce = entry.approval_nonce.clone();
        let now = approval_gc_now_unix_ms().unwrap();
        {
            let mut store = PendingApprovalStore::open(path.clone()).unwrap();
            store.insert(entry, now).unwrap();
            store
                .consume(&nonce, &"ab".repeat(32), ConsumedOutcome::Confirmed)
                .unwrap();
        }
        let backend = stellar_agent_network::keyring::KeyringRuleApprovalSpentStore::new(
            &profile.attestation_key_id,
        );
        for evidence_profile in ["different-profile", name] {
            let mut spent = SpentSet::default();
            spent
                .insert(
                    approval_nonce_spent_marker(
                        evidence_profile,
                        profile.chain_id.caip2_str(),
                        &nonce,
                    ),
                    now + DEFAULT_TTL_MS,
                    now,
                )
                .unwrap();
            backend.store(&spent.encode()).unwrap();
            assert_eq!(
                run(GcArgs {
                    profile: Some(name.to_owned()),
                    include_consumed: true
                })
                .await,
                0
            );
            let store = PendingApprovalStore::open(path.clone()).unwrap();
            assert_eq!(store.get(&nonce).is_none(), evidence_profile == name);
        }
    }

    /// A pending payload of `kind` that expires after `ttl_ms`.
    #[allow(
        clippy::panic,
        reason = "test-only; an unknown kind names a broken fixture"
    )]
    fn floor_entry(kind: &str, ttl_ms: u64) -> PendingApproval {
        use stellar_agent_core::approval::{
            ContextRuleProposalSnapshot, RuleProposalContextType, RuleProposalSigner,
        };
        use stellar_xdr::{
            AccountId, ContractId, Hash, InvokeContractArgs, PublicKey, ScAddress, ScVal,
            SorobanAuthorizedFunction, SorobanAuthorizedInvocation, Uint256,
        };
        static HOLDER: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(10);
        let uid = process_uid_for_attestation().unwrap();
        let account = |seed: u8| {
            stellar_strkey::ed25519::PublicKey([seed; 32])
                .to_string()
                .to_string()
        };
        match kind {
            "PaymentSimulated" => make_entry(ttl_ms),
            "TrustlineSimulated" => PendingApproval::new_trustline_pending(
                "b64xdr".to_owned(),
                b"fake-xdr-bytes",
                // A pending trustline approval is unique per holder and asset.
                account(HOLDER.fetch_add(1, std::sync::atomic::Ordering::SeqCst)),
                "USDC".to_owned(),
                account(5),
                None,
                100,
                12345,
                uid,
                ttl_ms,
            )
            .unwrap(),
            "X402Payment" => {
                let address = |seed| {
                    ScVal::Address(ScAddress::Account(AccountId(
                        PublicKey::PublicKeyTypeEd25519(Uint256([seed; 32])),
                    )))
                };
                let root = SorobanAuthorizedInvocation {
                    function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
                        contract_address: ScAddress::Contract(ContractId(Hash([3; 32]))),
                        function_name: "transfer".try_into().unwrap(),
                        args: vec![address(4), address(5), ScVal::from(123i128)]
                            .try_into()
                            .unwrap(),
                    }),
                    sub_invocations: vec![].try_into().unwrap(),
                };
                PendingApproval::new_x402_pending(&[7; 32], &root, None, uid, ttl_ms).unwrap()
            }
            "RuleProposalSimulated" => PendingApproval::new_rule_proposal_pending(
                stellar_strkey::Contract([6; 32]).to_string().to_string(),
                stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE.to_owned(),
                "stellar:testnet".to_owned(),
                ContextRuleProposalSnapshot::new(
                    RuleProposalContextType::Default,
                    "rule".to_owned(),
                    None,
                    vec![RuleProposalSigner::delegated(account(8), true)],
                    vec![],
                    vec![0],
                    false,
                    false,
                ),
                "rule".to_owned(),
                uid,
                ttl_ms,
            )
            .unwrap(),
            "ClaimSimulated" => PendingApproval::new_claim_pending(
                "xdr".to_owned(),
                b"xdr",
                "ab".repeat(36),
                format!("B{}", "A".repeat(57)),
                "XLM".to_owned(),
                1,
                account(3),
                100,
                1,
                uid,
                ttl_ms,
            )
            .unwrap(),
            other => panic!("no fixture for {other}"),
        }
    }

    /// Consumes three `kind` payloads of a testnet profile whose nonce markers
    /// are absent from the protected record: one expired, one whose expiry
    /// equals the record's time floor and lies ahead of the wall clock, and
    /// one above the floor. When `collected` holds, plain `approve gc`
    /// collects the expired tombstone, `--include-consumed` the one at the
    /// floor, and the third stays. Otherwise all three stay.
    ///
    /// Returns the profile, the pending file with the attested payload at
    /// the floor still pending, that payload's nonce, and its attestation. A
    /// rule payload carries a version 4 attestation under a key seeded at the
    /// profile's attestation coordinate. The profile's RPC endpoint is a
    /// closed loopback port.
    async fn lapsed_case(
        name: &str,
        kind: &str,
        collected: bool,
    ) -> (
        stellar_agent_core::profile::Profile,
        std::path::PathBuf,
        Vec<u8>,
        String,
        [u8; 32],
    ) {
        use stellar_agent_core::approval::{
            AttestedApprover, ConsumedOutcome, RuleApprovalSpentStore, SpentSet,
        };
        // Creation, insertion and collection share a local clock so scheduler
        // delays cannot expire the short-lived payload before insertion.
        let time = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(
            approval_gc_now_unix_ms().unwrap(),
        ));
        let observed = time.clone();
        let _clock = stellar_agent_core::timefmt::test_clock::install(std::sync::Arc::new(
            stellar_agent_core::timefmt::MockClock::new(move || {
                Ok(observed.load(std::sync::atomic::Ordering::SeqCst))
            }),
        ));
        let signer = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";
        let mut profile =
            stellar_agent_core::profile::Profile::builder_testnet(name, signer, name, name)
                .with_profile_name(name)
                .with_noop_engine()
                .build();
        profile.rpc_url = "http://127.0.0.1:1".to_owned();
        stellar_agent_core::profile::loader::save(name, &profile).unwrap();
        let path = default_approval_dir().unwrap().join(format!("{name}.toml"));
        let (past, lapsed, live) = (
            floor_entry(kind, 50),
            floor_entry(kind, DEFAULT_TTL_MS),
            floor_entry(kind, 2 * DEFAULT_TTL_MS),
        );
        let nonces = [&past, &lapsed, &live].map(|entry| entry.approval_nonce.clone());
        let blob = {
            let mut store = PendingApprovalStore::open(path.clone()).unwrap();
            let now = approval_gc_now_unix_ms().unwrap();
            for entry in [past, lapsed.clone(), live] {
                store.insert(entry, now).unwrap();
            }
            if kind == "RuleProposalSimulated" {
                let blob = rule_attestation(&profile, store.get(&nonces[1]).unwrap());
                store
                    .record_rule_proposal_attestation(&nonces[1], blob, AttestedApprover::Local)
                    .unwrap();
                blob
            } else {
                store
                    .record_attestation(&nonces[1], [1; 32], AttestedApprover::Local)
                    .unwrap();
                [1; 32]
            }
        };
        let snapshot = {
            let mut store = PendingApprovalStore::open(path.clone()).unwrap();
            let snapshot = std::fs::read(&path).unwrap();
            for nonce in &nonces {
                assert!(
                    store
                        .consume(nonce, &"ab".repeat(32), ConsumedOutcome::Unknown)
                        .unwrap()
                );
            }
            snapshot
        };
        let mut spent = SpentSet::default();
        spent
            .insert([9; 32], u64::MAX, lapsed.expires_at_unix_ms)
            .unwrap();
        stellar_agent_network::keyring::KeyringRuleApprovalSpentStore::new(
            &profile.attestation_key_id,
        )
        .store(&spent.encode())
        .unwrap();
        time.fetch_add(60, std::sync::atomic::Ordering::SeqCst);
        let present = || {
            let store = PendingApprovalStore::open(path.clone()).unwrap();
            nonces.clone().map(|nonce| store.get(&nonce).is_some())
        };
        for (include_consumed, expected) in
            [(false, [false, true, true]), (true, [false, false, true])]
        {
            let expected = if collected { expected } else { [true; 3] };
            assert_eq!(
                run(GcArgs {
                    profile: Some(name.to_owned()),
                    include_consumed,
                })
                .await,
                0
            );
            assert_eq!(
                present(),
                expected,
                "{kind}, include_consumed {include_consumed}"
            );
        }
        let nonce = nonces[1].clone();
        (profile, path, snapshot, nonce, blob)
    }

    /// Seeds an attestation key at `profile`'s coordinate and returns the
    /// version 4 attestation of the rule proposal `entry` under it.
    fn rule_attestation(
        profile: &stellar_agent_core::profile::Profile,
        entry: &PendingApproval,
    ) -> [u8; 32] {
        use base64::Engine as _;
        use stellar_agent_core::approval::{
            ApprovalKind, AttestationBinding, AttestedApprover, attestation::compute_attestation_v4,
        };
        let key = [0x41; 32];
        keyring_core::Entry::new(
            &profile.attestation_key_id.service,
            &profile.attestation_key_id.account,
        )
        .unwrap()
        .set_password(&base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key))
        .unwrap();
        let ApprovalKind::RuleProposalSimulated {
            proposal_sha256, ..
        } = &entry.kind
        else {
            unreachable!("a rule proposal entry");
        };
        compute_attestation_v4(
            &key,
            &AttestationBinding::new(
                &stellar_agent_core::profile::name::profile_name_for_approval(profile),
                "stellar:testnet",
            ),
            &entry.approval_nonce,
            proposal_sha256,
            &entry.process_uid,
            &entry.attested_lifetime(),
            &AttestedApprover::Local,
        )
    }

    /// A signed transaction envelope with no operations.
    fn signed_envelope_xdr() -> String {
        use stellar_xdr::{
            Limits, Memo, MuxedAccount, Preconditions, SequenceNumber, Transaction,
            TransactionEnvelope, TransactionExt, TransactionV1Envelope, Uint256, WriteXdr as _,
        };
        TransactionEnvelope::Tx(TransactionV1Envelope {
            tx: Transaction {
                source_account: MuxedAccount::Ed25519(Uint256([1; 32])),
                fee: 100,
                seq_num: SequenceNumber(1),
                cond: Preconditions::None,
                memo: Memo::None,
                operations: vec![].try_into().unwrap(),
                ext: TransactionExt::V0,
            },
            signatures: vec![].try_into().unwrap(),
        })
        .to_xdr_base64(Limits::none())
        .unwrap()
    }

    /// The error code of an MCP tool result.
    fn tool_code(result: &impl serde::Serialize) -> String {
        let result = serde_json::to_value(result).unwrap();
        let envelope: serde_json::Value =
            serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap();
        envelope["error"]["code"].as_str().unwrap().to_owned()
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn a_lapsed_x402_tombstone_is_collected_and_its_restored_payload_refused() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = StellarAgentHomeGuard::new(home.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let (profile, path, snapshot, nonce, _) =
            lapsed_case("gc-floor-x402", "X402Payment", true).await;
        std::fs::write(&path, snapshot).unwrap();
        let server = stellar_agent_mcp::server::WalletServer::new(profile).unwrap();
        let refusal = server.spend_x402_approval_for_test(&nonce).unwrap_err();
        assert_eq!(tool_code(&refusal), "policy.approval_required");
        let store = PendingApprovalStore::open(path).unwrap();
        assert_eq!(store.get(&nonce).unwrap().kind.kind_name(), "X402Payment");
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn a_lapsed_rule_tombstone_is_collected_and_its_restored_payload_refused() {
        use base64::Engine as _;
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = StellarAgentHomeGuard::new(home.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let (profile, path, snapshot, nonce, blob) =
            lapsed_case("gc-floor-rule", "RuleProposalSimulated", true).await;
        let audit = &profile.audit_log_hash_chain_key_id;
        keyring_core::Entry::new(&audit.service, &audit.account)
            .unwrap()
            .set_password(&base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0x37; 32]))
            .unwrap();
        std::fs::write(&path, snapshot).unwrap();
        let server = stellar_agent_mcp::server::WalletServer::new(profile).unwrap();
        let result = server
            .call_stellar_rule_create_commit(
                stellar_agent_mcp::server::StellarRuleCreateCommitArgs {
                    chain_id: "stellar:testnet".to_owned(),
                    approval_nonce: nonce.clone(),
                    approval_attestation: Some(
                        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(blob),
                    ),
                },
            )
            .await
            .unwrap();
        assert_eq!(tool_code(&result), "policy.approval_required");
        let store = PendingApprovalStore::open(path).unwrap();
        assert_eq!(
            store.get(&nonce).unwrap().kind.kind_name(),
            "RuleProposalSimulated"
        );
    }

    /// The tombstones of SEP-43 sign-only requests carry the payment and
    /// trustline kinds. After collection, the sign-only spend of
    /// `stellar_sep43_sign_transaction` refuses the restored payload. A claim
    /// tombstone stays: its consumer does not read the floor.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn lapsed_classic_kind_tombstones_are_collected() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = StellarAgentHomeGuard::new(home.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        for (name, kind) in [
            ("gc-floor-payment", "PaymentSimulated"),
            ("gc-floor-trustline", "TrustlineSimulated"),
        ] {
            let (profile, path, snapshot, nonce, _) = lapsed_case(name, kind, true).await;
            std::fs::write(&path, snapshot).unwrap();
            let server = stellar_agent_mcp::server::WalletServer::new(profile).unwrap();
            let refusal = server
                .sep43_spend_approval_for_test(&nonce, &signed_envelope_xdr())
                .unwrap_err();
            assert_eq!(tool_code(&refusal), "policy.approval_required", "{kind}");
            let store = PendingApprovalStore::open(path).unwrap();
            assert_eq!(store.get(&nonce).unwrap().kind.kind_name(), kind);
        }
        lapsed_case("gc-floor-claim", "ClaimSimulated", false).await;
    }

    #[tokio::test]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    async fn retained_entry_evidence_excludes_floor_collection_without_durable_record() {
        use stellar_agent_core::approval::{
            RuleApprovalSpentStore, SpentSet, mainnet_fixtures::MainnetConsentFixture,
        };
        use stellar_agent_core::profile::caip2::Caip2;
        let core = MainnetConsentFixture::on_chain("gc-entry-evidence", Caip2::Testnet);
        let entry = core.payment(DEFAULT_TTL_MS);
        let (mut store, _) = core.consent(&entry);
        store
            .consume(
                &entry.approval_nonce,
                &"ab".repeat(32),
                stellar_agent_core::approval::ConsumedOutcome::Unknown,
            )
            .unwrap();
        drop(store);
        let mut encoded = serde_json::to_value(core.profile()).unwrap();
        encoded["protections"] = serde_json::json!("standard");
        encoded["version"] = serde_json::json!(2);
        let profile = serde_json::from_value(encoded).unwrap();
        stellar_agent_core::profile::loader::save(core.name(), &profile).unwrap();
        let mut spent = SpentSet::default();
        spent
            .insert([9; 32], u64::MAX, entry.expires_at_unix_ms)
            .unwrap();
        stellar_agent_network::keyring::KeyringRuleApprovalSpentStore::new(
            &core.profile().attestation_key_id,
        )
        .store(&spent.encode())
        .unwrap();
        assert!(
            stellar_agent_network::policy_state::approvals::ApprovalStatus::new(
                &stellar_agent_network::policy_state::PersistedWindowStore::for_profile(
                    core.name()
                ),
                &profile,
            )
            .states_by_nonce()
            .unwrap()
            .is_empty()
        );
        assert_eq!(
            run(GcArgs {
                profile: Some(core.name().into()),
                include_consumed: true
            })
            .await,
            0
        );
        assert!(
            PendingApprovalStore::open(core.store_path())
                .unwrap()
                .get(&entry.approval_nonce)
                .is_some()
        );
    }

    #[tokio::test]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    async fn protected_testnet_floor_retains_tombstones_after_setting_change() {
        use stellar_agent_core::approval::witness::ApprovedKind;
        use stellar_agent_core::approval::{
            RuleApprovalSpentStore, SpentSet, mainnet_fixtures::MainnetConsentFixture,
        };
        use stellar_agent_core::profile::caip2::Caip2;
        for disabled in [false, true] {
            let mut f = super::super::revoke::tests::Fixture::from_core_of(
                MainnetConsentFixture::on_chain("gc-retained-testnet", Caip2::Testnet),
                ApprovedKind::Payment,
            );
            f.consent();
            PendingApprovalStore::open(f.core.store_path())
                .unwrap()
                .consume(
                    &f.entry.approval_nonce,
                    &"ab".repeat(32),
                    stellar_agent_core::approval::ConsumedOutcome::Unknown,
                )
                .unwrap();
            let mut spent = SpentSet::default();
            spent
                .insert([9; 32], u64::MAX, f.entry.expires_at_unix_ms)
                .unwrap();
            let spent_store = stellar_agent_network::keyring::KeyringRuleApprovalSpentStore::new(
                &f.core.profile().attestation_key_id,
            );
            spent_store.store(&spent.encode()).unwrap();
            if disabled {
                let mut encoded = serde_json::to_value(f.core.profile()).unwrap();
                encoded["protections"] = serde_json::json!("standard");
                encoded["version"] = serde_json::json!(2);
                stellar_agent_core::profile::loader::save(
                    f.core.name(),
                    &serde_json::from_value(encoded).unwrap(),
                )
                .unwrap();
            }
            assert_eq!(
                run(GcArgs {
                    profile: Some(f.core.name().into()),
                    include_consumed: true
                })
                .await,
                0
            );
            assert!(
                PendingApprovalStore::open(f.core.store_path())
                    .unwrap()
                    .get(&f.entry.approval_nonce)
                    .is_some()
            );
            let marker = stellar_agent_core::approval::approval_nonce_spent_marker(
                f.core.name(),
                Caip2::Testnet.caip2_str(),
                &f.entry.approval_nonce,
            );
            spent
                .insert(marker, u64::MAX, f.entry.expires_at_unix_ms)
                .unwrap();
            spent_store.store(&spent.encode()).unwrap();
            assert_eq!(
                run(GcArgs {
                    profile: Some(f.core.name().into()),
                    include_consumed: true
                })
                .await,
                0
            );
            assert!(
                PendingApprovalStore::open(f.core.store_path())
                    .unwrap()
                    .get(&f.entry.approval_nonce)
                    .is_none()
            );
        }
    }

    /// A mainnet tombstone at the floor stays; a testnet one in the same home goes.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    async fn a_lapsed_mainnet_tombstone_stays() {
        use stellar_agent_core::approval::{RuleApprovalSpentStore, SpentSet};
        let mut fixture = super::super::revoke::tests::Fixture::new();
        fixture.consent();
        let path = fixture.core.store_path();
        let nonce = fixture.entry.approval_nonce.clone();
        PendingApprovalStore::open(path.clone())
            .unwrap()
            .consume(
                &nonce,
                &"ab".repeat(32),
                stellar_agent_core::approval::ConsumedOutcome::Unknown,
            )
            .unwrap();
        let mut spent = SpentSet::default();
        spent
            .insert([9; 32], u64::MAX, fixture.entry.expires_at_unix_ms)
            .unwrap();
        stellar_agent_network::keyring::KeyringRuleApprovalSpentStore::new(
            &fixture.core.profile().attestation_key_id,
        )
        .store(&spent.encode())
        .unwrap();
        assert!(spent.lapsed(fixture.entry.expires_at_unix_ms));
        assert_eq!(
            run(GcArgs {
                profile: Some(fixture.core.name().to_owned()),
                include_consumed: true,
            })
            .await,
            0
        );
        assert!(
            PendingApprovalStore::open(path)
                .unwrap()
                .get(&nonce)
                .is_some()
        );
        lapsed_case("gc-floor-beside-mainnet", "X402Payment", true).await;
    }

    /// `GcArgs` as the command line parses it.
    #[derive(Debug, clap::Parser)]
    struct GcCommand {
        #[command(flatten)]
        args: GcArgs,
    }

    #[tokio::test]
    #[serial]
    async fn flag_selects_the_combined_collection() {
        use clap::Parser as _;
        use stellar_agent_core::approval::{ApprovalKind, ConsumedOutcome};
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home_guard = StellarAgentHomeGuard::new(home.path());
        let profile = "__stellar_agent_approve_test_gc_consumed";
        let path = default_approval_dir()
            .unwrap()
            .join(format!("{profile}.toml"));
        let entry = make_entry(DEFAULT_TTL_MS);
        let nonce = entry.approval_nonce.clone();
        {
            let mut store = PendingApprovalStore::open(path.clone()).unwrap();
            store
                .insert(entry, approval_gc_now_unix_ms().unwrap())
                .unwrap();
            assert!(
                store
                    .consume(&nonce, &"ab".repeat(32), ConsumedOutcome::Confirmed)
                    .unwrap()
            );
        }

        let default = GcCommand::try_parse_from(["gc", "--profile", profile]).unwrap();
        assert!(!default.args.include_consumed);
        assert_eq!(run(default.args).await, 0);
        assert!(
            matches!(
                PendingApprovalStore::open(path.clone())
                    .unwrap()
                    .get(&nonce)
                    .map(|e| &e.kind),
                Some(ApprovalKind::Consumed { .. })
            ),
            "without the flag the consumed entry stays"
        );

        let flagged =
            GcCommand::try_parse_from(["gc", "--profile", profile, "--include-consumed"]).unwrap();
        assert!(flagged.args.include_consumed);
        assert_eq!(run(flagged.args).await, 0);
        assert!(
            PendingApprovalStore::open(path.clone())
                .unwrap()
                .get(&nonce)
                .is_some()
        );
        let receipts = stellar_agent_core::profile::receipt::ReceiptStore::open(profile).unwrap();
        receipts
            .begin_submission_with_approval(
                stellar_agent_core::profile::receipt::PairExclusionPolicy::Ordinary,
                "hash",
                &"ab".repeat(32),
                "source",
                1,
                0,
                100,
                Some(&nonce),
            )
            .unwrap();
        receipts.mark_submitted("hash").unwrap();
        receipts.mark_approval_consumed("hash").unwrap();
        let flagged =
            GcCommand::try_parse_from(["gc", "--profile", profile, "--include-consumed"]).unwrap();
        assert_eq!(run(flagged.args).await, 0);
        let store = PendingApprovalStore::open(path).unwrap();
        assert!(
            store.get(&nonce).is_none(),
            "the flag removes the consumed entry"
        );
        assert_eq!(store.len(), 0);
    }
}
