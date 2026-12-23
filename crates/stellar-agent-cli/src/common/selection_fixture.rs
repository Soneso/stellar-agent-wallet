//! A stored testnet profile with library-produced retained operations, its
//! receipts and holds, and a mocked primary endpoint, for the status and
//! clear selection tests in both builds.
//!
//! Every record comes from the window store's own producers: an operation
//! opens through [`OperationRecorder::open`], begins its attempt with a mint,
//! is claimed as its signing boundary claims it, exposes its classic
//! identity and reaches `sent_outcome_unknown`. Settled cancelled records
//! compact to tombstones; unresolved protected pairs remain. Nothing is signed or sent. The
//! profile's endpoint keeps its stored HTTPS identity and is routed to the
//! mock on this thread.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "test fixture; a failed setup is a failed test"
)]

use std::sync::{Arc, Mutex};

use serde_json::Value;
use stellar_agent_core::audit_log::AuditWriter;
use stellar_agent_core::envelope::OutputFormat;
use stellar_agent_core::profile::ProtectionSetting;
use stellar_agent_core::profile::receipt::ReceiptStore;
use stellar_agent_core::profile::schema::{PolicyEngineKind, Profile};
use stellar_agent_network::policy_state::{
    AttemptAuthorization, AttemptEnvelope, AttemptRequest, BusinessId, ChainScope, ClearForm,
    DomainBinding, ExposureIdentity, IntentSlot, MintAuthority, MintRequest, OpenOutcome,
    OpenRequest, OperationId, OperationKind, OperationLink, OperationRecorder, OperationResult,
    OperationState, OperationTool, PersistedWindowStore, PolicyAuthorityBinding, SubmissionHold,
    TransitionEvidence,
};

use crate::test_rpc::ClassicRpc;

/// The stored primary host, routed to the mock.
pub(crate) const PRIMARY_HOST: &str = "rpc.example.invalid";

/// The stored oracle host, routed to the mock when enabled.
pub(crate) const ORACLE_HOST: &str = "oracle.example.invalid";

/// The source account of every seeded submission.
pub(crate) const SOURCE: &str = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";

/// Authorization lifetime used by the status and selection test fixtures, in
/// milliseconds (1 minute).
pub(crate) const FIXTURE_AUTHORIZATION_TTL_MS: u64 = 60_000;

/// Governing policy-authority horizon used by the status and selection test
/// fixtures, in milliseconds (10 minutes).
pub(crate) const FIXTURE_GOVERNING_HORIZON_MS: u64 = 600_000;

/// The sequence every seeded submission consumes.
pub(crate) const SEQUENCE: i64 = 7;

/// One seeded classic exposure.
#[derive(Debug, Clone)]
pub(crate) struct Seeded {
    /// The retained operation; `None` for an exposure outside an operation.
    pub(crate) operation_id: Option<OperationId>,
    /// The transaction hash, 64 lowercase hex characters.
    pub(crate) tx_hash: String,
    /// The envelope hash, which is the receipt key.
    pub(crate) envelope_hash: String,
    /// The signed `maxTime`; zero for none.
    pub(crate) max_time: u64,
}

/// The stored testnet profile, its routed mock primary and its seeding writer.
pub(crate) struct TestnetFixture {
    /// The profile name, also the `--profile` value.
    pub(crate) name: String,
    /// The profile as stored.
    pub(crate) profile: Profile,
    /// The server answering as a testnet [`ClassicRpc`] funding [`SOURCE`].
    pub(crate) server: wiremock::MockServer,
    seed_writer: Arc<Mutex<AuditWriter>>,
    _routes: Option<crate::common::protected_write::TestRoutesGuard>,
    _home: stellar_agent_test_support::StellarAgentHomeGuard,
    sandbox: stellar_agent_test_support::sandbox::StateSandbox,
}

impl TestnetFixture {
    /// A stored testnet profile named `name`, protected when `protected`,
    /// with a fresh data root, the in-memory keyring and a policy pin.
    pub(crate) async fn new(name: &str, protected: bool) -> Self {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().expect("sandbox");
        let home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring");
        let server = ClassicRpc::testnet(&[SOURCE]).serve().await;
        let routes =
            crate::common::protected_write::set_test_routes(&[(PRIMARY_HOST, &server.uri())]);
        let profile = build_profile(name, protected, sandbox.path());
        stellar_agent_network::keyring::rotate_keyring_secret_32(
            &profile.audit_log_hash_chain_key_id.service,
            &profile.audit_log_hash_chain_key_id.account,
        )
        .expect("audit key");
        let fixture = Self {
            name: name.to_owned(),
            profile,
            server,
            seed_writer: Arc::new(Mutex::new(
                AuditWriter::open(sandbox.path().join(format!("{name}.seed.jsonl")), None)
                    .expect("seed writer"),
            )),
            _routes: Some(routes),
            _home: home,
            sandbox,
        };
        fixture.save();
        fixture
    }

    /// The directory of the stored profile files.
    pub(crate) fn profiles_dir(&self) -> std::path::PathBuf {
        self.sandbox.path().join("profiles")
    }

    /// The data root of this fixture.
    pub(crate) fn root(&self) -> &std::path::Path {
        self.sandbox.path()
    }

    /// Persists `self.profile` to the fixture's profiles directory.
    pub(crate) fn save(&self) {
        stellar_agent_core::profile::loader::save_to_dir(
            &self.name,
            &self.profile,
            &self.profiles_dir(),
        )
        .expect("save profile");
    }

    /// Re-routes the stored primary and oracle hosts on this thread.
    pub(crate) fn route_oracle(&mut self, oracle_uri: &str) {
        self._routes = None;
        self._routes = Some(crate::common::protected_write::set_test_routes(&[
            (PRIMARY_HOST, &self.server.uri()),
            (ORACLE_HOST, oracle_uri),
        ]));
    }

    /// Equips this protected testnet fixture with an enrolled owner key,
    /// independent primary/oracle provider records, an installation
    /// enablement nonce, a signed v2 protected-testnet policy pinned on the
    /// window store, and thread-local routes to the primary and `oracle_uri`.
    /// Call after seeding any exposed operations (since [`Self::seed_exposed`]
    /// removes its temporary pin).
    pub(crate) fn enable_protected(&mut self, oracle_uri: &str) {
        use sha2::Digest as _;
        use stellar_agent_core::policy::v1::verified::{
            OwnerKeySource, PinMode, PolicyLoad, load_verified_policy,
        };
        use stellar_agent_core::policy::v1::{PolicyStateStore, canonical, signature};
        use stellar_agent_core::profile::schema::{
            PrimaryProviderRecord, ProviderRecord, default_policy_dir,
            protections_enablement_entry_ref,
        };

        let submit_timeout_seconds = self.profile.submit_timeout_seconds;
        let audit_log_path = self.profile.audit_log_path.clone();
        let mut profile = Profile::builder_testnet_named(
            &self.name,
            "stellar-agent-signer",
            &self.name,
            "stellar-agent-nonce",
            &self.name,
        )
        .policy_engine(PolicyEngineKind::V1)
        .protections(ProtectionSetting::MainnetEquivalent)
        .rpc_url(format!("https://{PRIMARY_HOST}"))
        .primary_provider(PrimaryProviderRecord::new(
            "Fixture primary operator",
            PRIMARY_HOST,
        ))
        .oracle_provider_url(
            url::Url::parse(&format!("https://{ORACLE_HOST}")).expect("oracle url"),
        )
        .oracle_provider(ProviderRecord::new(
            "Fixture oracle operator",
            ORACLE_HOST,
            true,
        ))
        .audit_log_path(audit_log_path)
        .build();
        profile.submit_timeout_seconds = submit_timeout_seconds;
        self.profile = profile;
        self.save();

        let owner_sk = ed25519_dalek::SigningKey::from_bytes(&[11; 32]);
        let owner_pk = owner_sk.verifying_key().to_bytes();
        let owner_g = stellar_strkey::ed25519::PublicKey(owner_pk).to_string();
        keyring_core::Entry::new(
            &self.profile.policy_owner_key_id.service,
            &self.profile.policy_owner_key_id.account,
        )
        .expect("owner entry")
        .set_password(&owner_g)
        .expect("store owner key");

        let nonce = "fixture-enablement-nonce";
        let nonce_digest: [u8; 32] = sha2::Sha256::digest(nonce.as_bytes()).into();
        let nonce_hex = stellar_agent_core::hex::encode(&nonce_digest);

        let body = include_str!("../../../stellar-agent-core/tests/fixtures/policy-v2.toml")
            .replace(
                "scope = \"profile:operator\"",
                &format!("scope = \"profile:{}\"", self.name),
            )
            .replace(
                "profile = \"operator\"",
                &format!("profile = \"{}\"", self.name),
            )
            .replace(
                "0000000000000000000000000000000000000000000000000000000000000000",
                &nonce_hex,
            )
            .replace("stellar:mainnet", "stellar:testnet")
            .replace("[mainnet]", "[mainnet]\nchain = \"stellar:testnet\"");
        let canonical = canonical::canonical_bytes(&body).expect("canonical policy");
        let sig_bytes = signature::sign(&signature::digest(&canonical), &owner_sk);
        let sig_hex = stellar_agent_core::hex::encode(&sig_bytes);
        let signed =
            format!("{body}\n[signature]\nowner_id = \"{owner_g}\"\nsig = \"{sig_hex}\"\n");

        let policy_dir = default_policy_dir().expect("policy dir");
        std::fs::create_dir_all(&policy_dir).expect("policy dir");
        let policy_path = policy_dir.join(format!("{}.toml", self.name));
        std::fs::write(&policy_path, signed).expect("write policy");

        let window = self.window();
        std::fs::create_dir_all(window.path().parent().expect("window dir")).expect("window dir");
        // Establish the first policy pin before storing the enablement nonce
        // (once a nonce exists, an absent pin is refused as continuity loss).
        load_verified_policy(
            &PolicyLoad {
                path: &policy_path,
                profile: &self.profile,
                profile_name: &self.name,
                owner_pubkey: &owner_pk,
                owner_source: OwnerKeySource::Keyring,
                window_path: window.path(),
            },
            PolicyStateStore::new(),
            PinMode::Advance,
        )
        .expect("pin enabled protected testnet policy");

        let nonce_coord =
            protections_enablement_entry_ref(&self.profile.policy_window_state_key_id);
        keyring_core::Entry::new(&nonce_coord.service, &nonce_coord.account)
            .expect("nonce entry")
            .set_password(nonce)
            .expect("store enablement nonce");

        self.route_oracle(oracle_uri);
    }

    /// Runs `seed` under the policy pin a mint compares with, then removes
    /// the pin, so a Noop-engine server without an enrolled owner starts.
    fn pinned<T>(&self, seed: impl FnOnce() -> T) -> T {
        use stellar_agent_core::policy::pin::{self, Pin, PinScope};
        use stellar_agent_core::policy::state_lock::WindowStoreLock;
        let window = self.window();
        std::fs::create_dir_all(window.path().parent().expect("policy directory"))
            .expect("policy directory");
        let scope = PinScope::for_profile(window.path(), &self.profile);
        {
            let lock = WindowStoreLock::acquire_for(
                window.path(),
                &self.profile.policy_window_state_key_id,
            )
            .expect("window lock");
            pin::write_for_test(&lock, &scope, &Pin::new(1, [7; 32], [9; 32]).expect("pin"))
                .expect("write pin");
        }
        let seeded = seed();
        let entry = scope.pin_entry_ref();
        keyring_core::Entry::new(&entry.service, &entry.account)
            .expect("pin entry")
            .delete_credential()
            .expect("remove pin");
        seeded
    }

    /// Switches the stored profile's protection setting, as an operator
    /// disables or re-enables protections. Stored provenance is untouched.
    pub(crate) fn set_protected(&mut self, protected: bool) {
        self.profile = build_profile(&self.name, protected, self.sandbox.path());
        self.save();
    }

    /// The profile's persisted spending window.
    pub(crate) fn window(&self) -> PersistedWindowStore {
        PersistedWindowStore::for_profile(&self.name)
    }

    /// The profile's receipt store.
    pub(crate) fn receipts(&self) -> ReceiptStore {
        ReceiptStore::open(&self.name).expect("receipt store")
    }

    /// The bytes of the window file, or empty when it does not exist.
    pub(crate) fn window_bytes(&self) -> Vec<u8> {
        std::fs::read(self.window().path()).unwrap_or_default()
    }

    /// The JSON-RPC methods the primary received, in order.
    pub(crate) async fn requests(&self) -> Vec<String> {
        crate::test_rpc::methods(&self.server).await
    }

    /// The rows of the profile's own audit log.
    pub(crate) fn audit_rows(&self) -> usize {
        std::fs::read_to_string(&self.profile.audit_log_path)
            .map(|text| text.lines().count())
            .unwrap_or(0)
    }

    /// Opens an operation under `business_id` and exposes its first attempt
    /// with transaction hash `[n; 32]` and envelope hash `[n ^ 0xff; 32]`,
    /// leaving it in `sent_outcome_unknown`.
    pub(crate) fn seed_exposed(&self, business_id: &str, n: u8, max_time: u64) -> Seeded {
        self.pinned(|| self.seed_exposed_pinned(business_id, n, max_time))
    }

    fn seed_exposed_pinned(&self, business_id: &str, n: u8, max_time: u64) -> Seeded {
        let tx_hash = [n; 32];
        let envelope = [n ^ 0xff; 32];
        let window = self.window();
        let now_ms = stellar_agent_core::timefmt::now_unix_ms().expect("clock");
        let handle = {
            let mut guard = self.seed_writer.lock().expect("writer");
            let mut recorder = OperationRecorder::new(&window, &self.profile, &mut *guard, "open");
            match recorder
                .open(&OpenRequest {
                    business_id: Some(BusinessId::parse(business_id).expect("business id")),
                    tool: OperationTool::CliPay,
                    kind: OperationKind::Pay,
                    envelope_xdr: Some("AAAASTORED".to_owned()),
                    intent: IntentSlot::Canonical {
                        intent_digest: tx_hash,
                        intent: serde_json::json!({ "op": "pay" }),
                    },
                    prepared_decision: Some(serde_json::json!({ "decision": "allow" })),
                    rule_ttl_ms: None,
                })
                .expect("open")
            {
                OpenOutcome::New(handle) => handle,
                other => panic!("a fresh business id opens a new operation: {other:?}"),
            }
        };
        let mint = MintRequest {
            pair_policy: if self.profile.protection_requirements().is_protected() {
                stellar_agent_core::profile::receipt::PairExclusionPolicy::Checked
            } else {
                stellar_agent_core::profile::receipt::PairExclusionPolicy::Ordinary
            },
            intent_digest: Some(tx_hash),
            predecessor: None,
            approval_operation: None,
            chain: self.profile.chain_id,
            consumer: stellar_agent_network::checked::CheckedConsumer::CliPay,
            binding: DomainBinding::Transaction {
                unsigned_envelope_sha256: envelope,
                tx_hash,
                source: SOURCE.to_owned(),
                sequence: SEQUENCE,
                max_time: (max_time > 0).then_some(max_time),
            },
            policy_sequence: 1,
            policy_digest: [7; 32],
            authority: MintAuthority::Policy(PolicyAuthorityBinding {
                policy_digest: [7; 32],
                policy_sequence: 1,
                rule_index: 0,
                evaluated_at_ms: now_ms,
                governing_until_ms: now_ms + FIXTURE_GOVERNING_HORIZON_MS,
                scope: stellar_agent_core::protected::decision::AuthorityScope::Classic,
            }),
            chain_deadline_ms: None,
            restriction_end_ms: None,
            authorization_ttl_ms: FIXTURE_AUTHORIZATION_TTL_MS,
            bindings: stellar_agent_network::checked::digest::BindingFacts {
                endpoint: None,
                signer: [2; 32],
                policy: [3; 32],
                enablement: [4; 32],
                witness: None,
                reservation: None,
                authority: [7; 32],
                audit: [8; 32],
                restriction: None,
            },
            holds: vec![],
            parent: None,
            operation: Some(OperationLink {
                operation_id: handle.id(),
                attempt_index: 1,
            }),
            floor: None,
            native_reservation: None,
        };
        let started = {
            let mut guard = self.seed_writer.lock().expect("writer");
            let mut recorder = OperationRecorder::new(&window, &self.profile, &mut *guard, "begin");
            recorder
                .begin_attempt(
                    &handle,
                    &AttemptRequest {
                        envelope: Some(AttemptEnvelope {
                            xdr: "AAAAENVELOPE".to_owned(),
                            unsigned_envelope_sha256: envelope,
                        }),
                        authorization: AttemptAuthorization::Mint(Box::new(mint.clone())),
                        send_by_ms: u64::MAX,
                    },
                )
                .expect("begin")
        };
        let minted = started.minted.as_ref().expect("minted");
        window
            .claim_minted_for_test(&self.profile, &mint, minted)
            .expect("claim");
        {
            let mut guard = self.seed_writer.lock().expect("writer");
            let mut recorder =
                OperationRecorder::new(&window, &self.profile, &mut *guard, "expose");
            recorder
                .expose(
                    handle.id(),
                    started.attempt_index,
                    &ExposureIdentity::Classic {
                        envelope_sha256: envelope,
                        tx_hash,
                        sequence: SEQUENCE,
                        max_time,
                        receipt: stellar_agent_core::hex::encode(&envelope),
                    },
                    Some(1_000),
                )
                .expect("expose");
            recorder
                .transition(
                    handle.id(),
                    Some(started.attempt_index),
                    OperationState::SentOutcomeUnknown,
                    &TransitionEvidence::default(),
                )
                .expect("unknown");
        }
        Seeded {
            operation_id: Some(handle.id()),
            tx_hash: stellar_agent_core::hex::encode(&tx_hash),
            envelope_hash: stellar_agent_core::hex::encode(&envelope),
            max_time,
        }
    }

    /// Seeds an exposed operation as [`Self::seed_exposed`] does, cancels it
    /// with its transaction hash as its result, and runs pruning past terminal
    /// retention. An unresolved protected pair keeps its record.
    pub(crate) fn seed_cancelled(&self, business_id: &str, n: u8) -> Seeded {
        let seeded = self.seed_exposed(business_id, n, 0);
        let id = seeded.operation_id.expect("operation");
        let window = self.window();
        {
            let mut guard = self.seed_writer.lock().expect("writer");
            let mut recorder =
                OperationRecorder::new(&window, &self.profile, &mut *guard, "cancel");
            recorder
                .transition(
                    id,
                    Some(1),
                    OperationState::Cancelled,
                    &TransitionEvidence {
                        clear: Some(ClearForm::Untimed),
                        result: Some(OperationResult {
                            tx_hash: Some([n; 32]),
                            ..OperationResult::default()
                        }),
                        ..TransitionEvidence::default()
                    },
                )
                .expect("cancel");
        }
        self.compact(n);
        seeded
    }

    /// Runs one operation write past the terminal retention of every
    /// record closed so far. The library compacts only settled records.
    pub(crate) fn compact(&self, n: u8) {
        let later = stellar_agent_core::timefmt::now_unix_ms().expect("clock")
            + stellar_agent_network::policy_state::operations::TERMINAL_RETENTION_MS
            + 1_000;
        let _clock = stellar_agent_network::clock::set_now_ms_for_test(later);
        let window = self.window();
        let mut guard = self.seed_writer.lock().expect("writer");
        let mut recorder = OperationRecorder::new(&window, &self.profile, &mut *guard, "compact");
        recorder
            .open(&OpenRequest {
                business_id: Some(
                    BusinessId::parse(&format!("compaction-{n}")).expect("business id"),
                ),
                tool: OperationTool::CliPay,
                kind: OperationKind::Pay,
                envelope_xdr: Some("AAAASTORED".to_owned()),
                intent: IntentSlot::Canonical {
                    intent_digest: [n ^ 0x55; 32],
                    intent: serde_json::json!({ "op": "pay" }),
                },
                prepared_decision: Some(serde_json::json!({ "decision": "allow" })),
                rule_ttl_ms: None,
            })
            .expect("compacting write");
    }

    /// Writes a submitted receipt for `seeded`.
    pub(crate) fn seed_receipt(&self, seeded: &Seeded) {
        let receipts = self.receipts();
        receipts
            .try_begin(
                &seeded.envelope_hash,
                &seeded.tx_hash,
                SOURCE,
                SEQUENCE,
                seeded.max_time,
                1_000,
            )
            .expect("receipt");
        receipts
            .mark_submitted(&seeded.envelope_hash)
            .expect("submitted");
    }

    /// Records an authenticated hold for `seeded` through
    /// [`PersistedWindowStore::record_pending`], taken `age_ms` ago.
    pub(crate) fn seed_hold(&self, seeded: &Seeded, age_ms: u64) {
        use stellar_agent_core::policy::v1::criteria::state_store::{
            StateKey, WindowEntry, WindowLimit,
        };
        let now_ms = stellar_agent_core::timefmt::now_unix_ms().expect("clock");
        self.window()
            .record_pending(
                &self.profile,
                &[WindowEntry::new(
                    StateKey::new(&self.name, 1, "native", 86_400),
                    now_ms,
                    75,
                    WindowLimit::Amount {
                        asset: "native".to_owned(),
                        window: "1d".to_owned(),
                        max_stroops: 1_000_000,
                    },
                )],
                &SubmissionHold {
                    destinations: Default::default(),
                    chain_scope: ChainScope::for_chain(self.profile.chain_id),
                    id: seeded.envelope_hash.clone(),
                    tx_hash: seeded.tx_hash.clone(),
                    source: SOURCE.to_owned(),
                    sequence: SEQUENCE,
                    max_time: seeded.max_time,
                    pending_since_ms: now_ms.saturating_sub(age_ms),
                    submission_ledger: 1_000,
                    submission_anchor: None,
                    operator_required: false,
                },
            )
            .expect("hold");
    }

    /// An exposure outside any operation: hash `[n; 32]`, envelope
    /// `[n ^ 0xff; 32]`.
    pub(crate) fn unlinked(n: u8, max_time: u64) -> Seeded {
        Seeded {
            operation_id: None,
            tx_hash: stellar_agent_core::hex::encode(&[n; 32]),
            envelope_hash: stellar_agent_core::hex::encode(&[n ^ 0xff; 32]),
            max_time,
        }
    }

    /// Runs `tx status` with the selectors and returns its exit code and
    /// its rendered envelope.
    pub(crate) async fn cli_status(
        &self,
        tx_hash: Option<&str>,
        business_id: Option<&str>,
        retry_recovery: bool,
    ) -> (i32, Value) {
        crate::common::render::take_rendered_for_test();
        let code = crate::commands::tx::status::run(&crate::commands::tx::status::StatusArgs {
            tx_hash: tx_hash.map(str::to_owned),
            business_id: business_id.map(str::to_owned),
            profile: Some(self.name.clone()),
            output: OutputFormat::Json,
            retry_recovery,
        })
        .await;
        (code, crate::test_rpc::last_rendered())
    }

    /// A server on the profile as currently stored, whose primary is the
    /// loopback mock. The server keeps this startup profile.
    ///
    /// # Errors
    ///
    /// The server's startup refusal.
    pub(crate) fn mcp_server(
        &self,
    ) -> Result<
        stellar_agent_mcp::server::WalletServer,
        stellar_agent_core::policy::BuildRegistryError,
    > {
        let mut profile = self.profile.clone();
        profile.rpc_url = self.server.uri();
        stellar_agent_mcp::server::WalletServer::new(profile)
    }

    /// Calls `stellar_transaction_status` on `server` and returns its error
    /// flag and envelope.
    pub(crate) async fn mcp_status(
        &self,
        server: &stellar_agent_mcp::server::WalletServer,
        tx_hash: Option<&str>,
        business_id: Option<&str>,
        retry_recovery: bool,
    ) -> (bool, Value) {
        let result = server
            .call_stellar_transaction_status(
                stellar_agent_mcp::server::StellarTransactionStatusArgs {
                    chain_id: self.profile.chain_id.to_string(),
                    tx_hash: tx_hash.map(str::to_owned),
                    business_id: business_id.map(str::to_owned),
                    retry_recovery,
                },
            )
            .await
            .expect("tool result");
        let text = &result.content[0].as_text().expect("text").text;
        (
            result.is_error == Some(true),
            serde_json::from_str(text).expect("envelope"),
        )
    }

    /// Runs `tx receipt clear` on `envelope_hash` and returns its exit code
    /// and its rendered envelope.
    pub(crate) async fn clear(
        &self,
        envelope_hash: &str,
        acknowledge: bool,
        acknowledge_unbounded: bool,
    ) -> (i32, Value) {
        use crate::commands::tx::receipt::{ClearArgs, ReceiptArgs, ReceiptSubcommand};
        crate::common::render::take_rendered_for_test();
        let code = crate::commands::tx::receipt::run(&ReceiptArgs {
            subcommand: ReceiptSubcommand::Clear(ClearArgs {
                envelope_hash: envelope_hash.to_owned(),
                profile: Some(self.name.clone()),
                acknowledge,
                acknowledge_unbounded,
                output: OutputFormat::Json,
            }),
        })
        .await;
        (code, crate::test_rpc::last_rendered())
    }
}

/// The stored profile `name` under the data root `root`.
fn build_profile(name: &str, protected: bool, root: &std::path::Path) -> Profile {
    Profile::builder_testnet_named(
        name,
        "stellar-agent-signer",
        name,
        "stellar-agent-nonce",
        name,
    )
    .policy_engine(PolicyEngineKind::Noop)
    .protections(if protected {
        ProtectionSetting::MainnetEquivalent
    } else {
        ProtectionSetting::Standard
    })
    .rpc_url(format!("https://{PRIMARY_HOST}"))
    .audit_log_path(root.join(format!("{name}.audit.jsonl")))
    .build()
}
