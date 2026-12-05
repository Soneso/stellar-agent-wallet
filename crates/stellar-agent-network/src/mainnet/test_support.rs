//! A mainnet profile with its authorization ledger, receipt store and keyed
//! audit writer, for integration tests of the authorized submission path.
//!
//! For tests only: the module exists only with the `mainnet-write` and
//! `test-helpers` features. A binary built with `test-helpers` embeds the
//! test-only `STELLAR_AGENT_HOME` override, which the release binary check
//! refuses. A grant is
//! minted through the window store's own mint, so the authorized submission
//! consumes it as it consumes a resolved grant.
//!
//! The fixture fixes the process-wide mainnet clock and installs the
//! in-memory keyring while it lives. Every caller holds the `mainnet_clock`
//! serial key beside its other serial keys.
//! A fixture that cannot be set up or inspected panics with the cause, so
//! the calling test fails.

#![allow(
    clippy::panic,
    clippy::expect_used,
    reason = "test fixture; a failed inspection is a failed test"
)]

use std::path::{Path, PathBuf};
use std::sync::Arc;

use stellar_agent_test_support::signed_envelope::SignedTestEnvelope;

use super::AuthorizationId;
use super::fixtures::{self, LedgerFixture};
use crate::StellarRpcClient;
use crate::submission_record::{AuditWriterHandle, WalletSubmissionRecorder};
use crate::submit::MainnetSubmitGrant;

/// A mainnet profile in a temporary directory, for tests of the authorized
/// submission path.
pub struct AuthorizedSubmissionFixture {
    fx: LedgerFixture,
}

#[cfg(test)]
pub(super) async fn authorization_restriction_contract() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use stellar_agent_core::mainnet::toolset_grant::{ToolsetGrantEvidence, ToolsetGrantFacts};
    struct Evidence {
        drops: Arc<AtomicUsize>,
        drop_clock: Arc<AtomicUsize>,
        requirements: stellar_agent_core::profile::ProtectionRequirements,
    }
    impl ToolsetGrantEvidence for Evidence {
        fn facts(&self) -> ToolsetGrantFacts<'_> {
            panic!("local refusal reads no restriction facts")
        }
        fn requirements(&self) -> stellar_agent_core::profile::ProtectionRequirements {
            self.requirements
        }
    }
    impl Drop for Evidence {
        fn drop(&mut self) {
            self.drops.fetch_add(1, Ordering::SeqCst);
            self.drop_clock
                .store(crate::clock::test_reads::count(), Ordering::SeqCst);
        }
    }
    let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().expect("sandbox");
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
    let f = AuthorizedSubmissionFixture::new("authorization-restriction", 10_000);
    let client = StellarRpcClient::new("https://rpc.example.invalid").expect("client");
    let envelope = f.envelope(10, 1_000);
    let drops = Arc::new(AtomicUsize::new(0));
    let drop_clock = Arc::new(AtomicUsize::new(0));
    let restriction = super::restriction::ToolsetRestriction::new(Box::new(Evidence {
        drops: Arc::clone(&drops),
        drop_clock: Arc::clone(&drop_clock),
        requirements: f.fx.profile.protection_requirements(),
    }));
    let (id, grant) = f.restricted_grant(&envelope, &client, "restriction", restriction);
    let MainnetSubmitGrant::Tx(auth) = &grant;
    assert_eq!(auth.id(), id);
    assert!(auth.payload._restriction.is_some());
    assert_eq!(drops.load(Ordering::SeqCst), 0);
    let clock_reads = crate::clock::test_reads::count();
    let recorder = f.recorder(None, f.writer());
    let result = crate::submit::authorized_submission(
        &client,
        None,
        envelope.signed.envelope_xdr(),
        std::time::Duration::from_secs(1),
        stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
        None,
        &recorder,
        super::MainnetConsumer::CliPay,
        grant,
    )
    .await;
    assert!(matches!(
        result,
        Err(super::refusal::AuthorizedPathError::Refused(
            super::MainnetPrecondition::ChainNotMainnet
        ))
    ));
    assert_eq!(drops.load(Ordering::SeqCst), 1);
    assert!(drop_clock.load(Ordering::SeqCst) > clock_reads);
    assert!(f.is_open(id));
}

impl std::fmt::Debug for AuthorizedSubmissionFixture {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthorizedSubmissionFixture")
            .field("profile", &self.fx.name)
            .finish_non_exhaustive()
    }
}

/// Consumes `minted`, the window store's mint record for `request`, with
/// `binding`, as its consumer does.
///
/// The recorded and fresh audit facts are equal, so only the store's own
/// consumption checks decide.
///
/// # Errors
///
/// Every refusal of
/// [`crate::policy_state::PersistedWindowStore::consume_authorization`].
pub fn consume_minted(
    store: &crate::policy_state::PersistedWindowStore,
    profile: &stellar_agent_core::profile::schema::Profile,
    request: &crate::policy_state::MintRequest,
    minted: &crate::policy_state::MintedRecord,
    binding: &crate::policy_state::ConsumptionBinding,
) -> Result<(), crate::policy_state::WindowStoreError> {
    let audit = super::types::AuditFacts {
        segment: [0; 32],
        log_path_digest: [0; 32],
        anchored_count: 0,
    };
    let expect = crate::policy_state::ConsumeExpect::new(
        stellar_agent_core::profile::name::profile_name_for_approval(profile),
        request.chain,
        request.consumer,
        request.binding.clone(),
        request.policy_sequence,
        request.policy_digest,
        request.authority.clone(),
        minted
            .reservation
            .as_ref()
            .map(crate::policy_state::WindowReservation::id),
        minted.bindings_digest,
        audit,
        &super::types::RecomputedFacts {
            content_digest: request.binding.content_digest(),
            entries_digest: super::digest::entries_digest(&request.holds),
            audit,
        },
    );
    store
        .consume_authorization(profile, minted.id, &expect, binding)
        .map(|_| ())
}

/// Durably claims `minted`, the window store's mint record for `request`, as
/// its signing boundary does before a signature is attached.
///
/// # Errors
///
/// Every refusal of
/// [`crate::policy_state::PersistedWindowStore::claim_authorization`].
pub fn claim_minted(
    store: &crate::policy_state::PersistedWindowStore,
    profile: &stellar_agent_core::profile::schema::Profile,
    request: &crate::policy_state::MintRequest,
    minted: &crate::policy_state::MintedRecord,
) -> Result<u64, crate::policy_state::WindowStoreError> {
    let expect = crate::policy_state::ClaimExpect {
        operation: request.operation,
        intent_digest: request.intent_digest,
        predecessor: request.predecessor,
        domain: request.binding.domain(),
        consumer: request.consumer,
        bindings_digest: minted.bindings_digest,
        policy_sequence: request.policy_sequence,
        policy_digest: request.policy_digest,
        authority: request.authority.clone(),
    };
    store.claim_authorization(profile, minted.id, &expect)
}

/// The signed envelope a test submits and the unsigned envelope a grant
/// binds, built from the fixture's source and sequence.
#[derive(Debug)]
pub struct FixtureEnvelope {
    /// The envelope the submission sends.
    pub signed: SignedTestEnvelope,
    /// The same transaction unsigned, which the grant binds.
    pub unsigned: SignedTestEnvelope,
}

impl AuthorizedSubmissionFixture {
    /// A fixture whose stores are fresh, with the mainnet clock fixed at
    /// `now_ms`.
    ///
    /// # Panics
    ///
    /// When a store cannot be set up.
    #[must_use]
    pub fn new(label: &str, now_ms: u64) -> Self {
        Self {
            fx: LedgerFixture::new(label, now_ms),
        }
    }

    /// Moves the fixed mainnet clock to `now_ms`.
    pub fn set_now(&mut self, now_ms: u64) {
        self.fx.clock.set(now_ms);
        self.fx.now = now_ms;
    }

    /// The profile's keyed, anchored audit writer.
    #[must_use]
    pub fn writer(&self) -> AuditWriterHandle {
        Arc::clone(&self.fx.writer)
    }

    /// The profile's active audit log.
    #[must_use]
    pub fn audit_log_path(&self) -> &Path {
        &self.fx.profile.audit_log_path
    }

    /// The fixture's temporary directory.
    #[must_use]
    pub fn dir(&self) -> &Path {
        self.fx.dir.path()
    }

    /// The receipt store's file, or `None` when the store names none.
    #[must_use]
    pub fn receipts_file(&self) -> Option<PathBuf> {
        self.fx.receipts.file_path().ok()
    }

    /// A payment from the fixture's source at its sequence, of
    /// `amount_stroops`, valid until `max_time_s`.
    #[must_use]
    pub fn envelope(&self, amount_stroops: i64, max_time_s: u64) -> FixtureEnvelope {
        let build = |signed: bool| {
            let builder = SignedTestEnvelope::builder(fixtures::SIGNER_SEED)
                .network_passphrase(stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE)
                .time_bounds(0, max_time_s)
                .sequence(fixtures::SEQUENCE)
                .amount_stroops(amount_stroops);
            if signed {
                builder.build()
            } else {
                builder.unsigned().build()
            }
        };
        FixtureEnvelope {
            signed: build(true),
            unsigned: build(false),
        }
    }

    /// Mints a grant over `envelope` for `client`'s endpoint under the
    /// fixture's policy authority, holding `hold_stroops` in the window when
    /// given and nothing otherwise. `nonce` labels the caller's grant and
    /// binds no approval: an approval authority needs a durable record.
    #[must_use]
    pub fn grant(
        &self,
        envelope: &FixtureEnvelope,
        client: &StellarRpcClient,
        hold_stroops: Option<i128>,
        nonce: &str,
    ) -> (AuthorizationId, MainnetSubmitGrant) {
        let binding = fixtures::tx_binding(
            envelope.unsigned.envelope_xdr(),
            envelope.unsigned.tx_hash_hex(),
        );
        let authorization = self.fx.mint(
            binding,
            &self.holds(hold_stroops),
            Some((client.url.authority(), client.id())),
            nonce,
        );
        (authorization.id(), MainnetSubmitGrant::Tx(authorization))
    }

    /// [`Self::grant`] returning the underlying store error rather than panicking.
    ///
    /// # Errors
    /// Returns every refusal from [`crate::policy_state::PersistedWindowStore::mint_authorization`].
    pub fn try_grant(
        &self,
        envelope: &FixtureEnvelope,
        client: &StellarRpcClient,
        hold_stroops: Option<i128>,
        nonce: &str,
    ) -> Result<(AuthorizationId, MainnetSubmitGrant), crate::policy_state::WindowStoreError> {
        let binding = fixtures::tx_binding(
            envelope.unsigned.envelope_xdr(),
            envelope.unsigned.tx_hash_hex(),
        );
        let authorization = self.fx.try_mint(
            binding,
            &self.holds(hold_stroops),
            Some((client.url.authority(), client.id())),
            nonce,
        )?;
        Ok((authorization.id(), MainnetSubmitGrant::Tx(authorization)))
    }

    /// Seeds an authenticated legacy v21 snapshot with an open grant legitimately
    /// representable before v22 pair ownership, for testing later-stage recorder defenses.
    #[must_use]
    pub fn seed_legacy_v21_grant(
        &self,
        envelope: &FixtureEnvelope,
        client: &StellarRpcClient,
        hold_stroops: Option<i128>,
    ) -> (AuthorizationId, MainnetSubmitGrant) {
        let binding = fixtures::tx_binding(
            envelope.unsigned.envelope_xdr(),
            envelope.unsigned.tx_hash_hex(),
        );
        let authorization = self.fx.seed_legacy_v21_grant(
            binding,
            &self.holds(hold_stroops),
            Some((client.url.authority(), client.id())),
            None,
        );
        (authorization.id(), MainnetSubmitGrant::Tx(authorization))
    }

    /// [`Self::grant`] whose authorization holds `restriction`, as a
    /// restricted resolution leaves it.
    #[must_use]
    pub fn restricted_grant(
        &self,
        envelope: &FixtureEnvelope,
        client: &StellarRpcClient,
        nonce: &str,
        restriction: super::restriction::ToolsetRestriction,
    ) -> (AuthorizationId, MainnetSubmitGrant) {
        let (id, MainnetSubmitGrant::Tx(mut authorization)) =
            self.grant(envelope, client, None, nonce);
        authorization.payload._restriction = Some(restriction);
        (id, MainnetSubmitGrant::Tx(authorization))
    }

    /// The wallet recorder of a `stellar_pay_commit` submission sizing the
    /// holds of [`Self::grant`], writing through `writer`.
    #[must_use]
    pub fn recorder(
        &self,
        hold_stroops: Option<i128>,
        writer: AuditWriterHandle,
    ) -> WalletSubmissionRecorder<'_> {
        self.fx.recorder(self.holds(hold_stroops), Some(writer))
    }

    /// Whether the ledger lists `id` as open.
    #[must_use]
    pub fn is_open(&self, id: AuthorizationId) -> bool {
        self.fx.is_open(id)
    }

    /// Whether the ledger still records `id` in any state.
    ///
    /// # Panics
    ///
    /// When the window store cannot be read or decoded, or a record's `id` or
    /// `state` does not decode to its typed form: an inspection failure
    /// never reads as absence.
    #[must_use]
    pub fn is_recorded(&self, id: AuthorizationId) -> bool {
        let wire = self.wire();
        let mut recorded = false;
        for (index, record) in records(&wire, "authorizations").into_iter().enumerate() {
            let record_id = typed_id(record, "authorizations", index, "id");
            typed_state(record, index);
            recorded |= record_id == id;
        }
        recorded
    }

    /// The number of reservation holds the window store keeps.
    ///
    /// # Panics
    ///
    /// When the window store cannot be read or decoded, or a hold's
    /// `authorization_id` or `amount` does not decode to its typed form.
    #[must_use]
    pub fn holds_recorded(&self) -> usize {
        let wire = self.wire();
        let holds = records(&wire, "holds");
        for (index, hold) in holds.iter().enumerate() {
            let _ = typed_id(hold, "holds", index, "authorization_id");
            typed_amount(hold, index);
        }
        holds.len()
    }

    /// The window store's file.
    #[must_use]
    pub fn window_store_path(&self) -> &Path {
        self.fx.window.path()
    }

    fn holds(
        &self,
        hold_stroops: Option<i128>,
    ) -> Vec<stellar_agent_core::policy::v1::criteria::state_store::WindowEntry> {
        hold_stroops
            .map(|amount| fixtures::hold(&self.fx.name, self.fx.now, amount))
            .into_iter()
            .collect()
    }

    /// The window store's body, a JSON object after the store's 32-byte tag.
    fn wire(&self) -> serde_json::Map<String, serde_json::Value> {
        let path = self.fx.window.path();
        let bytes = std::fs::read(path)
            .unwrap_or_else(|error| panic!("the window store {} reads: {error}", path.display()));
        let body = bytes
            .get(32..)
            .filter(|body| !body.is_empty())
            .unwrap_or_else(|| {
                panic!(
                    "the window store holds {} bytes, short of its 32-byte tag and a body",
                    bytes.len()
                )
            });
        match serde_json::from_slice(body) {
            Ok(serde_json::Value::Object(wire)) => wire,
            Ok(other) => panic!("the window store body is not an object: {other}"),
            Err(error) => panic!("the window store body does not decode: {error}"),
        }
    }
}

type WireObject = serde_json::Map<String, serde_json::Value>;

/// The states of the ledger's `AuthorizationState`, as the store writes them.
const LEDGER_STATES: [&str; 5] = ["open", "claimed", "used", "expired", "invalidated"];

/// The objects of the list `field` of `wire`. The store omits an empty list,
/// so an absent field is empty; any other shape fails.
fn records<'w>(wire: &'w WireObject, field: &str) -> Vec<&'w WireObject> {
    let items = match wire.get(field) {
        None => return Vec::new(),
        Some(serde_json::Value::Array(items)) => items,
        Some(other) => panic!("the window store's {field} is not a list: {other}"),
    };
    items
        .iter()
        .enumerate()
        .map(|(index, item)| {
            item.as_object()
                .unwrap_or_else(|| panic!("{field}[{index}] is not an object: {item}"))
        })
        .collect()
}

/// The field `key` of `record`, the entry `index` of `field`.
fn required<'r>(
    record: &'r WireObject,
    field: &str,
    index: usize,
    key: &str,
) -> &'r serde_json::Value {
    record
        .get(key)
        .unwrap_or_else(|| panic!("{field}[{index}].{key} is missing"))
}

/// An authorization identifier, decoded as the ledger decodes one: 64
/// lowercase hex characters.
fn typed_id(record: &WireObject, field: &str, index: usize, key: &str) -> AuthorizationId {
    let value = required(record, field, index, key);
    serde_json::from_value(value.clone())
        .unwrap_or_else(|error| panic!("{field}[{index}].{key} is no identifier: {value}: {error}"))
}

/// An authorization's state, one of the ledger's states.
fn typed_state(record: &WireObject, index: usize) {
    let value = required(record, "authorizations", index, "state");
    if !value
        .as_str()
        .is_some_and(|state| LEDGER_STATES.contains(&state))
    {
        panic!("authorizations[{index}].state is no ledger state: {value}");
    }
}

/// A hold's amount, decoded as the store decodes one: a decimal string of an
/// `i128`.
fn typed_amount(record: &WireObject, index: usize) -> i128 {
    let value = required(record, "holds", index, "amount");
    value
        .as_str()
        .and_then(|text| text.parse::<i128>().ok())
        .unwrap_or_else(|| panic!("holds[{index}].amount is no decimal amount: {value}"))
}
