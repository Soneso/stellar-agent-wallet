//! Test fixture: an enabled protected profile whose owner-signed policy admits
//! one WebAuthn approval credential, under a temporary `STELLAR_AGENT_HOME`.
//!
//! Compiled only under `#[cfg(test)]` or the `test-helpers` feature.
//! [`ProtectedConsentFixture`] writes what the production loaders read: the
//! profile under `profiles/`, the owner public key, attestation key and
//! enablement nonce in the mock keyring, and a policy signed by a fixed owner
//! seed under `policies/`, pinned by a first load. Every consent it produces
//! runs the production path: a challenge from [`super::issue_presence`],
//! an assertion from the test-support authenticator over that challenge, and
//! [`super::verify_presence`]. Nothing here builds a verified value
//! directly.
//!
//! The fixture sets a process-wide environment variable and installs a fresh
//! mock keyring, so a test that uses it runs under `#[serial]`.

#![allow(
    clippy::expect_used,
    reason = "test fixture: a failed setup step is a bug in the calling test"
)]

use std::path::{Path, PathBuf};
use std::time::Instant;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::Digest as _;
use stellar_agent_test_support::StellarAgentHomeGuard;
use stellar_agent_test_support::webauthn::{
    FLAG_UP, FLAG_UV, TestAssertion, TestAuthenticator, fixture_authenticator,
};

use super::AssertionInput;
use super::attest::{ConsentAudit, ConsentAuthorization, Surface, attest_and_persist};
use super::attestation::{AttestationBinding, AttestedApprover};
use super::intent::{ClassicIntent, IntentAsset, IntentBase, IntentPayload, MemoFact};
use super::presence::{
    PendingPresence, PresenceListener, VerifiedPresence, issue_intent_presence, issue_presence,
    presence_origin, verify_presence,
};
use super::presence_policy::PresenceApprovalAuthority;
use super::store::{PendingApproval, PendingApprovalStore};
use super::subject::SubjectKind;
use crate::audit_log::writer::AuditWriter;
use crate::profile::schema::{KeyringEntryRef, Profile};
use crate::protected::decision::{AuthorityScope, ProtectedDecision};
use crate::protected::verified_policy::VerifiedPolicy;

/// The endpoint host the fixture profile and policy name.
pub const ENDPOINT_HOST: &str = "rpc.example.invalid";

/// The oracle host the fixture profile's oracle URL and policy name.
pub const ORACLE_HOST: &str = "oracle.example.invalid";

/// The listener port of the fixture's expected origin.
pub const ORIGIN_PORT: u16 = 4100;

/// The fixed attestation key the fixture stores.
pub const ATTESTATION_KEY: [u8; 32] = [0x5a; 32];

/// The owner seed that signs the fixture's policies.
const OWNER_SEED: [u8; 32] = [11; 32];

/// The enablement nonce of the fixture installation.
pub const ENABLEMENT_NONCE: &str = "mainnet-consent-fixture-nonce";

/// The account the fixture policy allows payments to.
pub const ALLOWED_DESTINATION: &str = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";

/// The signer to pin for the fixture's classic envelopes and intents.
const CLASSIC_SOURCE: stellar_strkey::ed25519::PublicKey =
    stellar_strkey::ed25519::PublicKey([1; 32]);

/// Pins the source shared by the classic and contract payment fixtures.
pub fn set_fixture_signer(profile: &mut Profile) {
    profile.mcp_signer_default.account = CLASSIC_SOURCE.to_string().to_string();
}

/// The issuer of the `USD` asset the fixture policy allows trust lines to.
/// It differs from [`ALLOWED_DESTINATION`], so a test that retargets the
/// payment destination in the policy text leaves the trust line rule valid.
pub const TRUSTLINE_ISSUER: &str = "GADQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQOZPI";

/// The signed approval origin of the fixture's signed-origin policies.
pub const SIGNED_ORIGIN: &str = "https://approve.example.invalid:8443";

/// The RP ID of [`SIGNED_ORIGIN`].
pub const SIGNED_RP_ID: &str = "approve.example.invalid";

/// The certificate pin of the fixture's signed-origin policies.
pub const SIGNED_CERT_SPKI_SHA256: [u8; 32] = [0xab; 32];

/// Sets the wall clock close to the waiting deadline and returns that time and its guard.
///
/// # Panics
///
/// Panics if the fixture deadline is less than ten seconds after the epoch.
pub fn late_consent_clock(entry: &PendingApproval) -> (u64, crate::timefmt::test_clock::Guard) {
    // The challenge also uses a monotonic timer. Allow time for the test authenticator.
    const REMAINING_MS: u64 = 10_000;
    let at = entry.expires_at_unix_ms - REMAINING_MS;
    let guard = crate::timefmt::test_clock::install(std::sync::Arc::new(
        crate::timefmt::MockClock::new(move || Ok(at)),
    ));
    (at, guard)
}

/// An enabled protected profile with a signed policy, under a temporary home.
pub struct ProtectedConsentFixture {
    _guard: StellarAgentHomeGuard,
    home: stellar_agent_test_support::sandbox::StateSandbox,
    name: String,
    profile: Profile,
    owner: ed25519_dalek::SigningKey,
    sequence: i64,
}

impl std::fmt::Debug for ProtectedConsentFixture {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MainnetConsentFixture")
            .field("name", &self.name)
            .field("sequence", &self.sequence)
            .finish_non_exhaustive()
    }
}

/// Gives the protected `profile` the oracle on [`ORACLE_HOST`], the host the
/// fixture policies sign, with the provider records a protected profile with
/// an oracle needs. A present primary record is kept.
///
/// # Panics
///
/// Panics when the profile's RPC URL has no host.
pub fn set_fixture_oracle(profile: &mut Profile) {
    let primary_host =
        crate::profile::schema::provider_host(&profile.rpc_url).expect("primary host");
    profile.oracle_provider_url =
        Some(url::Url::parse(&format!("https://{ORACLE_HOST}")).expect("oracle URL"));
    let providers = profile.providers.get_or_insert_with(Default::default);
    providers.primary.get_or_insert_with(|| {
        crate::profile::schema::PrimaryProviderRecord::new("Fixture primary operator", primary_host)
    });
    providers.oracle = Some(crate::profile::schema::ProviderRecord::new(
        "Fixture oracle operator",
        ORACLE_HOST,
        true,
    ));
}

fn put(entry: &KeyringEntryRef, text: &str) {
    keyring_core::Entry::new(&entry.service, &entry.account)
        .expect("keyring entry")
        .set_password(text)
        .expect("keyring write");
}

/// The unsigned version 2 policy body of the mainnet profile `name` at
/// `sequence`, bound to `endpoint_host`, [`ORACLE_HOST`], and the digest of
/// [`ENABLEMENT_NONCE`], admitting `credentials` as approval credentials,
/// with one require-approval payment rule to [`ALLOWED_DESTINATION`], then
/// one require-approval claim rule and one trust line rule for `USD` of
/// [`TRUSTLINE_ISSUER`].
#[must_use]
pub fn policy_body_for(
    name: &str,
    endpoint_host: &str,
    sequence: i64,
    credentials: &[&TestAuthenticator],
) -> String {
    policy_body_with_origin(name, endpoint_host, sequence, credentials, None)
}

/// The unsigned policy `body` with the signed total cap `max_fee_stroops` for
/// contract transfers and with `recipient`, a C address, on every recipient
/// list of G accounts.
#[must_use]
pub fn with_contract_payments(body: &str, recipient: &str, max_fee_stroops: u32) -> String {
    let body = body.replace(
        "kinds = [\"G_ACCOUNT\"], allowlist = [",
        &format!("kinds = [\"G_ACCOUNT\", \"C_ACCOUNT\"], allowlist = [\"{recipient}\", "),
    );
    format!("contract_transfer_max_fee_stroops = {max_fee_stroops}\n{body}")
}

/// [`policy_body_for`] with `approval_origin` and
/// `approval_cert_spki_sha256` set to `origin` and its pin when given.
#[must_use]
pub fn policy_body_with_origin(
    name: &str,
    endpoint_host: &str,
    sequence: i64,
    credentials: &[&TestAuthenticator],
    origin: Option<(&str, &[u8; 32])>,
) -> String {
    let signed_origin = origin.map_or_else(String::new, |(origin, pin)| {
        format!(
            "approval_origin = \"{origin}\"\napproval_cert_spki_sha256 = \"{}\"\n",
            crate::hex::encode(pin)
        )
    });
    let digest = crate::hex::encode(&sha2::Sha256::digest(ENABLEMENT_NONCE.as_bytes()));
    let entries: String = credentials
        .iter()
        .map(|credential| {
            format!(
                "    {{ credential_id_b64url = \"{}\", public_key_sec1_b64url = \"{}\" }},\n",
                credential.credential_id_b64url(),
                credential.public_key_sec1_b64url()
            )
        })
        .collect();
    let rules = [
        "[[rules]]".to_owned(),
        "match = { tool = \"stellar_pay\", chain = \"stellar:mainnet\" }".to_owned(),
        "criteria = [".to_owned(),
        "    { kind = \"asset_allowlist\", assets = [\"native\"] },".to_owned(),
        format!(
            "    {{ kind = \"counterparty_allowlist\", kinds = [\"G_ACCOUNT\"], allowlist = [\"{ALLOWED_DESTINATION}\"] }},"
        ),
        "    { kind = \"per_tx_cap\", asset = \"native\", max_stroops = \"100\" },".to_owned(),
        "    { kind = \"per_period_cap\", window = \"1d\", asset = \"native\", max_stroops = \"200\" },"
            .to_owned(),
        "    { kind = \"rate_limit\", window = \"1d\", max_calls = 10 },".to_owned(),
        "]".to_owned(),
        "decision = \"require_approval\"".to_owned(),
        "allow_opaque_signing = false".to_owned(),
        "ttl_secs = 3600".to_owned(),
        String::new(),
        "[[rules]]".to_owned(),
        "match = { tool = \"stellar_claim\", chain = \"stellar:mainnet\" }".to_owned(),
        "criteria = [{ kind = \"rate_limit\", window = \"1d\", max_calls = 10 }]".to_owned(),
        "decision = \"require_approval\"".to_owned(),
        "ttl_secs = 3600".to_owned(),
        String::new(),
        "[[rules]]".to_owned(),
        "match = { tool = \"stellar_trustline\", chain = \"stellar:mainnet\" }".to_owned(),
        format!(
            "criteria = [{{ kind = \"asset_allowlist\", assets = [\"USD:{TRUSTLINE_ISSUER}\"] }}, {{ kind = \"rate_limit\", window = \"1d\", max_calls = 10 }}]"
        ),
        "decision = \"require_approval\"".to_owned(),
        "ttl_secs = 3600".to_owned(),
    ]
    .join("\n");
    format!(
        "version = 2\nscope = \"profile:{name}\"\nsequence = {sequence}\n\n[mainnet]\n\
         endpoint_host = \"{endpoint_host}\"\noracle_host = \"{ORACLE_HOST}\"\n\
         profile = \"{name}\"\n\
         installation_nonce_sha256 = \"{digest}\"\n\
         classic_max_fee_per_op_stroops = 500\nauthorization_ttl_seconds = 60\n\
         approval_credentials = [\n{entries}]\n{signed_origin}\
         [mainnet.cross_check_thresholds]\nnative = \"10000000000\"\n\n{rules}\n"
    )
}

/// Removes the installation bindings to model a policy before enablement.
pub fn remove_installation_binding(table: &mut dyn toml_edit::TableLike) {
    for field in crate::policy::v1::verified::INSTALLATION_BINDINGS {
        table.remove(field);
    }
}

/// `body` signed by `owner`, as the policy file holds it.
///
/// # Panics
///
/// Panics when `body` has no canonical form.
#[must_use]
pub fn signed_policy_text(body: &str, owner: &ed25519_dalek::SigningKey) -> String {
    use crate::policy::v1::{canonical, signature};
    let canonical = canonical::canonical_bytes(body).expect("canonical fixture policy");
    let sig = signature::sign(&signature::digest(&canonical), owner);
    format!(
        "{body}\n[signature]\nowner_id = \"{}\"\nsig = \"{}\"\n",
        stellar_strkey::ed25519::PublicKey(owner.verifying_key().to_bytes()),
        crate::hex::encode(&sig)
    )
}

impl ProtectedConsentFixture {
    /// An enabled mainnet profile `name` whose policy at sequence 1 admits
    /// the test-support fixture credential.
    ///
    /// # Panics
    ///
    /// Panics when a setup step fails.
    #[must_use]
    pub fn new(name: &str) -> Self {
        Self::with_profile(name, |_| {})
    }

    /// An enabled protected fixture on the selected actual chain.
    ///
    /// # Panics
    /// Panics when a setup step fails.
    #[must_use]
    pub fn on_chain(name: &str, chain: crate::profile::caip2::Caip2) -> Self {
        Self::with_chain_profile(name, chain, |_| {})
    }

    /// This constructor selects the protected chain before applying `edit`.
    ///
    /// # Panics
    /// The constructor panics if setup fails.
    #[must_use]
    pub fn with_chain_profile(
        name: &str,
        chain: crate::profile::caip2::Caip2,
        edit: impl FnOnce(&mut Profile),
    ) -> Self {
        Self::with_profile(name, |profile| {
            Self::set_chain(profile, chain);
            edit(profile);
        })
    }

    /// Selects the actual chain of a protected fixture profile.
    pub fn set_chain(profile: &mut Profile, chain: crate::profile::caip2::Caip2) {
        profile.chain_id = chain;
        profile.network_passphrase = chain.network_passphrase().to_owned();
        profile.protections =
            Some(crate::profile::protections::ProtectionSetting::MainnetEquivalent);
        profile.version = profile.protection_requirements().schema_version();
    }

    /// [`Self::new`] with `edit` applied to the profile before it is saved.
    ///
    /// # Panics
    ///
    /// Panics when a setup step fails.
    #[must_use]
    pub fn with_profile(name: &str, edit: impl FnOnce(&mut Profile)) -> Self {
        let mut fixture = Self::without_policy(None, name, edit);
        fixture.sign_policy(&[&fixture_authenticator()]);
        fixture.pin_policy();
        fixture
    }

    /// Verifies and pins the policy before the first protected call.
    ///
    /// # Panics
    /// Panics if the policy cannot be pinned.
    pub fn pin_policy(&self) {
        let name = self.name();
        let path = self.policy_path();
        let window = crate::profile::schema::default_policy_window_state_path_for(name);
        std::fs::create_dir_all(window.parent().expect("window directory"))
            .expect("create window directory");
        crate::policy::v1::verified::load_verified_policy(
            &crate::policy::v1::verified::PolicyLoad {
                path: &path,
                profile: &self.profile,
                profile_name: name,
                owner_pubkey: &self.owner.verifying_key().to_bytes(),
                owner_source: crate::policy::v1::verified::OwnerKeySource::Keyring,
                window_path: &window,
            },
            crate::policy::v1::PolicyStateStore::new(),
            crate::policy::v1::verified::PinMode::Advance,
        )
        .expect("first policy load pins the fixture policy");
        put(
            &crate::profile::schema::protections_enablement_entry_ref(
                &self.profile.policy_window_state_key_id,
            ),
            ENABLEMENT_NONCE,
        );
    }

    /// Starts a fresh profile in the previous sandbox, leaving its first policy to the caller.
    ///
    /// # Panics
    /// Panics if the sandbox or profile cannot be created.
    #[must_use]
    pub fn without_policy(
        previous: Option<Self>,
        name: &str,
        edit: impl FnOnce(&mut Profile),
    ) -> Self {
        let (home, guard, owner) = if let Some(previous) = previous {
            (previous.home, previous._guard, previous.owner)
        } else {
            stellar_agent_test_support::keyring_mock::install().expect("mock keyring");
            let home =
                stellar_agent_test_support::sandbox::StateSandbox::new().expect("temporary home");
            assert!(
                home.path()
                    .join(stellar_agent_test_support::sandbox::MARKER)
                    .is_file(),
                "owned wallet root is marked before the home guard"
            );
            let guard = StellarAgentHomeGuard::new(home.path());
            (
                home,
                guard,
                ed25519_dalek::SigningKey::from_bytes(&OWNER_SEED),
            )
        };
        let mut profile = Profile::builder_mainnet_named(
            name,
            format!("https://{ENDPOINT_HOST}"),
            &format!("stellar-agent-signer-{name}"),
            "default",
            &format!("stellar-agent-nonce-{name}"),
            "default",
        )
        .build();
        set_fixture_oracle(&mut profile);
        profile.audit_log_path = home.path().join("audit").join(format!("{name}.jsonl"));
        edit(&mut profile);

        put(
            &profile.policy_owner_key_id,
            &stellar_strkey::ed25519::PublicKey(owner.verifying_key().to_bytes()).to_string(),
        );
        put(
            &profile.attestation_key_id,
            &URL_SAFE_NO_PAD.encode(ATTESTATION_KEY),
        );
        crate::profile::loader::save_to_dir(name, &profile, &home.path().join("profiles"))
            .expect("save fixture profile");
        Self {
            home,
            _guard: guard,
            name: name.to_owned(),
            profile,
            owner,
            sequence: 0,
        }
    }

    /// The temporary `STELLAR_AGENT_HOME`.
    #[must_use]
    pub fn home(&self) -> &Path {
        self.home.path()
    }

    /// The profile name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The persisted profile.
    #[must_use]
    pub fn profile(&self) -> &Profile {
        &self.profile
    }

    /// The signed sequence of the current policy file.
    #[must_use]
    pub fn sequence(&self) -> i64 {
        self.sequence
    }

    /// The binding of the fixture profile on its actual chain.
    #[must_use]
    pub fn binding(&self) -> AttestationBinding<'_> {
        AttestationBinding::for_requirements(&self.name, self.profile.protection_requirements())
    }

    /// The expected origin of the fixture's ceremonies.
    #[must_use]
    pub fn origin() -> String {
        presence_origin(ORIGIN_PORT)
    }

    /// Changes only the saved signer account. Call [`Self::enroll_agent`] to
    /// supply the matching owner-signed identity.
    ///
    /// # Panics
    ///
    /// Panics if the fixture profile cannot be saved.
    pub fn set_signer_account(&mut self, seed: [u8; 32]) {
        self.profile.mcp_signer_default.account =
            stellar_agent_test_support::signed_envelope::account_id_for_seed(seed);
        crate::profile::loader::save_to_dir(
            &self.name,
            &self.profile,
            &self.home().join("profiles"),
        )
        .expect("save the changed signer account");
    }

    /// Stores `seed` and its owner-signed agent identity, as the enrollment
    /// of a protected profile does.
    ///
    /// # Panics
    ///
    /// Panics when the mock keyring refuses a write.
    pub fn enroll_agent(&self, seed: [u8; 32]) {
        let signer = &self.profile.mcp_signer_default;
        put(
            signer,
            &stellar_strkey::ed25519::PrivateKey(seed)
                .as_unredacted()
                .to_string(),
        );
        let record = crate::profile::signer_identity::SignerIdentityRecord::signed_for_test(
            ed25519_dalek::SigningKey::from_bytes(&seed)
                .verifying_key()
                .to_bytes(),
            &self.name,
            &self.profile,
            &self.owner,
        );
        put(
            &crate::profile::schema::signer_identity_entry_ref(signer),
            &record.render().expect("a signed record renders"),
        );
    }

    /// The pending store path of the fixture profile.
    #[must_use]
    pub fn store_path(&self) -> PathBuf {
        self.home
            .path()
            .join("approvals")
            .join(format!("{}.toml", self.name))
    }

    /// The signed policy file path.
    #[must_use]
    pub fn policy_path(&self) -> PathBuf {
        self.home
            .path()
            .join("policies")
            .join(format!("{}.toml", self.name))
    }

    /// The audit log path of the fixture profile.
    #[must_use]
    pub fn audit_path(&self) -> PathBuf {
        self.profile.audit_log_path.clone()
    }

    /// A writer over the fixture's audit log.
    ///
    /// # Panics
    ///
    /// Panics when the log cannot be opened.
    #[must_use]
    pub fn audit_writer(&self) -> AuditWriter {
        AuditWriter::open(self.audit_path(), None).expect("fixture audit writer")
    }

    /// The approval authority of the fixture profile.
    ///
    /// # Panics
    ///
    /// Panics when the name is refused, which no fixture name is.
    #[must_use]
    pub fn authority(&self) -> PresenceApprovalAuthority {
        PresenceApprovalAuthority::for_profile(&self.name).expect("fixture profile name")
    }

    /// The current verified policy, loaded as a challenge issuer loads it.
    ///
    /// # Panics
    ///
    /// Panics when the policy does not load.
    #[must_use]
    pub fn current_policy(&self) -> VerifiedPolicy {
        self.authority()
            .load_current()
            .expect("fixture policy loads")
            .into_policy()
    }

    /// The unsigned policy body at `sequence` admitting `credentials`.
    #[must_use]
    pub fn policy_body(&self, sequence: i64, credentials: &[&TestAuthenticator]) -> String {
        self.chain_policy_body(policy_body_for(
            &self.name,
            ENDPOINT_HOST,
            sequence,
            credentials,
        ))
    }

    fn chain_policy_body(&self, body: String) -> String {
        if self.profile.chain_id.is_mainnet() {
            body
        } else {
            body.replace("stellar:mainnet", self.profile.chain_id.caip2_str())
                .replace("[mainnet]\n", "[mainnet]\nchain = \"stellar:testnet\"\n")
        }
    }

    /// Signs `body` with the fixture owner and writes it as the policy file.
    ///
    /// # Panics
    ///
    /// Panics when `body` has no canonical form or the file cannot be written.
    pub fn write_signed(&self, body: &str) {
        self.write_signed_by(body, &self.owner);
    }

    /// Signs `body` with `owner` and writes it as the policy file.
    ///
    /// # Panics
    ///
    /// Panics when `body` has no canonical form or the file cannot be written.
    pub fn write_signed_by(&self, body: &str, owner: &ed25519_dalek::SigningKey) {
        let path = self.policy_path();
        std::fs::create_dir_all(path.parent().expect("policy directory"))
            .expect("create policy directory");
        std::fs::write(&path, signed_policy_text(body, owner)).expect("write fixture policy");
    }

    /// Signs a policy at the next sequence that admits `credentials` and
    /// writes it.
    pub fn sign_policy(&mut self, credentials: &[&TestAuthenticator]) {
        self.sequence += 1;
        let body = self.policy_body(self.sequence, credentials);
        self.write_signed(&body);
    }

    /// Signs a policy at the next sequence that admits `credentials` with
    /// [`SIGNED_ORIGIN`] and `pin`, and writes it.
    pub fn sign_signed_origin_policy(
        &mut self,
        credentials: &[&TestAuthenticator],
        pin: &[u8; 32],
    ) {
        self.sequence += 1;
        let body = self.chain_policy_body(policy_body_with_origin(
            &self.name,
            ENDPOINT_HOST,
            self.sequence,
            credentials,
            Some((SIGNED_ORIGIN, pin)),
        ));
        self.write_signed(&body);
    }

    /// An unattested payment of 10 stroops to [`ALLOWED_DESTINATION`] that
    /// lives `ttl_ms` from now.
    ///
    /// # Panics
    ///
    /// Panics when the process UID cannot be read.
    #[must_use]
    pub fn payment(&self, ttl_ms: u64) -> PendingApproval {
        let source = CLASSIC_SOURCE.to_string();
        super::fixtures::payment_pending(
            &source,
            ALLOWED_DESTINATION,
            "XLM",
            10,
            Some("approved"),
            100,
            7,
            super::process_uid_for_attestation().expect("process uid"),
            ttl_ms,
        )
    }

    /// An unattested approval of `kind` that lives `ttl_ms` from now: the
    /// payment of [`Self::payment`], a claim of a 10-stroop XLM balance, a
    /// trust line of 10 stroops to `USD` issued by [`TRUSTLINE_ISSUER`],
    /// or the x402 transfer of [`Self::x402`]. The policy body holds a
    /// require-approval rule for each classic kind.
    ///
    /// # Panics
    ///
    /// Panics when the process UID cannot be read.
    #[must_use]
    pub fn entry(&self, kind: super::witness::ApprovedKind, ttl_ms: u64) -> PendingApproval {
        use super::witness::ApprovedKind;
        let source = CLASSIC_SOURCE.to_string();
        let uid = || super::process_uid_for_attestation().expect("process uid");
        match kind {
            ApprovedKind::Payment => self.payment(ttl_ms),
            ApprovedKind::Claim => super::fixtures::claim_pending(
                &source,
                [3; 32],
                Some(("XLM", 10)),
                100,
                7,
                uid(),
                ttl_ms,
            ),
            ApprovedKind::Trustline => super::fixtures::trustline_pending(
                &source,
                "USD",
                TRUSTLINE_ISSUER,
                Some(10),
                100,
                7,
                uid(),
                ttl_ms,
            ),
            ApprovedKind::X402Payment => Self::x402_on_chain(ttl_ms, self.profile.chain_id),
        }
    }

    /// An unattested mainnet x402 approval without a home domain that lives
    /// `ttl_ms` from now: a transfer of 10 units of the asset contract
    /// `[3; 32]` from [`Self::x402_payer`] to the contract `[5; 32]`.
    ///
    /// # Panics
    ///
    /// Panics when the process UID cannot be read.
    #[must_use]
    pub fn x402(ttl_ms: u64) -> PendingApproval {
        Self::x402_on_chain(ttl_ms, crate::profile::caip2::Caip2::Mainnet)
    }

    fn x402_on_chain(ttl_ms: u64, chain: crate::profile::caip2::Caip2) -> PendingApproval {
        super::fixtures::x402_pending_on_chain(
            chain,
            super::fixtures::sc_contract(4),
            super::fixtures::sc_contract(5),
            ttl_ms,
        )
    }

    /// The paying contract of [`Self::x402`].
    #[must_use]
    pub fn x402_payer() -> String {
        stellar_strkey::Contract([4; 32])
            .to_string()
            .as_str()
            .to_owned()
    }

    /// An unattested intent-digest payment of 10 stroops to
    /// [`ALLOWED_DESTINATION`] that lives `ttl_ms` from now, with the
    /// canonical intent it binds under the current policy.
    ///
    /// # Panics
    ///
    /// Panics when the process UID cannot be read or the intent is refused.
    #[must_use]
    pub fn intent_payment(&self, ttl_ms: u64) -> (PendingApproval, ClassicIntent) {
        let mut entry = self.payment(ttl_ms);
        entry.subject_kind = SubjectKind::IntentDigest;
        let intent = ClassicIntent::new(
            IntentBase::new(
                self.profile.chain_id.caip2_str().to_owned(),
                CLASSIC_SOURCE.to_string().to_string(),
                self.current_policy().digest(),
                100,
                MemoFact::Text("approved".to_owned()),
            )
            .expect("fixture intent base"),
            IntentPayload::Pay {
                destination: ALLOWED_DESTINATION.to_owned(),
                asset: IntentAsset::Native,
                amount_stroops: 10,
            },
        )
        .expect("fixture intent");
        (entry, intent)
    }

    /// A canonical classic entry of `kind` on this fixture's chain.
    ///
    /// # Panics
    /// Panics for x402 or an invalid fixture intent.
    #[must_use]
    pub fn intent_entry(
        &self,
        kind: super::witness::ApprovedKind,
        ttl_ms: u64,
    ) -> (PendingApproval, ClassicIntent) {
        use super::witness::ApprovedKind;
        if kind == ApprovedKind::Payment {
            return self.intent_payment(ttl_ms);
        }
        let source = CLASSIC_SOURCE.to_string().to_string();
        let payload = match kind {
            ApprovedKind::Claim => Some(IntentPayload::Claim {
                balance_id: super::fixtures::balance_ids([3; 32]).0,
                asset: IntentAsset::Native,
                amount_stroops: 10,
                claimant: source.clone(),
            }),
            ApprovedKind::Trustline => Some(IntentPayload::Trustline {
                issuer: TRUSTLINE_ISSUER.to_owned(),
                code: "USD".to_owned(),
                limit_stroops: 10,
            }),
            _ => None,
        }
        .expect("classic kind");
        let intent = super::fixtures::classic_intent_no_memo(
            self.profile.chain_id,
            source,
            self.current_policy().digest(),
            payload,
        );
        let mut entry = self.entry(kind, ttl_ms);
        entry.subject_kind = SubjectKind::IntentDigest;
        (entry, intent)
    }

    /// A verified presence for `entry` and `intent` under `policy`: an
    /// intent challenge issued now at the fixture origin, signed by the
    /// fixture credential, and verified.
    ///
    /// # Panics
    ///
    /// Panics when any step refuses.
    #[must_use]
    pub fn intent_presence(
        &self,
        entry: &PendingApproval,
        policy: &VerifiedPolicy,
        intent: &ClassicIntent,
    ) -> VerifiedPresence {
        let origin = Self::origin();
        let pending = issue_intent_presence(
            entry,
            &self.binding(),
            policy,
            PresenceListener::Loopback(&origin),
            Some(intent),
            crate::timefmt::now_unix_ms().expect("clock"),
            Instant::now(),
        )
        .expect("issue an intent challenge");
        let assertion = Self::sign(&fixture_authenticator(), &pending);
        verify_presence(
            pending,
            Self::input(&assertion),
            crate::timefmt::now_unix_ms().expect("clock"),
            Instant::now(),
        )
        .expect("verified intent presence")
    }

    /// Inserts `entry` into the fixture store and consents to it and
    /// `intent` through the production attester. The consent uses a verified
    /// intent presence under the current policy. Returns the store and the
    /// recorded attestation.
    ///
    /// # Panics
    ///
    /// Panics when any step refuses.
    #[must_use]
    pub fn intent_consent(
        &self,
        entry: &PendingApproval,
        intent: &ClassicIntent,
    ) -> (PendingApprovalStore, Option<String>) {
        self.consent_with(entry, |policy| self.intent_presence(entry, policy, intent))
    }

    /// The `RequireApproval` decision the current policy records for the
    /// fixture profile on its actual chain, governing `governing_ttl_ms`.
    ///
    /// # Panics
    ///
    /// Panics when the policy does not load or the clock is unavailable.
    #[must_use]
    pub fn decision(&self, governing_ttl_ms: u64) -> ProtectedDecision {
        let policy = self.current_policy();
        ProtectedDecision::for_test(
            crate::policy::Decision::RequireApproval(crate::policy::ApprovalRequest::new(
                "fixture-decision".to_owned(),
                u32::try_from(governing_ttl_ms / 1_000).unwrap_or(u32::MAX),
            )),
            None,
            policy.digest(),
            policy.sequence(),
            0,
            &self.name,
            self.profile.chain_id.caip2_str(),
            crate::timefmt::now_unix_ms().expect("clock"),
            governing_ttl_ms,
            AuthorityScope::Classic,
        )
    }

    /// A challenge for `entry` under `policy`, issued now at the fixture
    /// origin.
    ///
    /// # Panics
    ///
    /// Panics when the issuer refuses.
    #[must_use]
    pub fn challenge(&self, entry: &PendingApproval, policy: &VerifiedPolicy) -> PendingPresence {
        let now_ms = crate::timefmt::now_unix_ms().expect("clock");
        issue_presence(
            entry,
            &self.binding(),
            policy,
            &Self::origin(),
            now_ms,
            Instant::now(),
        )
        .expect("issue a challenge")
    }

    /// The challenge bytes `pending` asks the authenticator to sign.
    ///
    /// # Panics
    ///
    /// Panics when the options carry no canonical challenge.
    #[must_use]
    pub fn challenge_bytes(pending: &PendingPresence) -> [u8; 32] {
        URL_SAFE_NO_PAD
            .decode(pending.options().challenge)
            .expect("canonical challenge")
            .try_into()
            .expect("32-byte challenge")
    }

    /// `authenticator`'s assertion with UP and UV over `pending`'s challenge
    /// at the fixture origin.
    #[must_use]
    pub fn sign(authenticator: &TestAuthenticator, pending: &PendingPresence) -> TestAssertion {
        authenticator.assert(
            Self::challenge_bytes(pending),
            &Self::origin(),
            super::presence::PRESENCE_RP_ID,
            FLAG_UP | FLAG_UV,
            1,
        )
    }

    /// `authenticator`'s assertion with UP and UV over `pending`'s challenge,
    /// at the RP ID its options name and the origin it binds.
    #[must_use]
    pub fn sign_issued(
        authenticator: &TestAuthenticator,
        pending: &PendingPresence,
    ) -> TestAssertion {
        authenticator.assert(
            Self::challenge_bytes(pending),
            pending.expected_origin(),
            &pending.options().rp_id,
            FLAG_UP | FLAG_UV,
            1,
        )
    }

    /// The assertion input of a test assertion.
    ///
    /// # Panics
    ///
    /// Panics when the assertion's signature is not a valid compact
    /// signature.
    #[must_use]
    pub fn input(assertion: &TestAssertion) -> AssertionInput {
        AssertionInput::new(
            assertion.credential_id.clone(),
            assertion.authenticator_data.clone(),
            assertion.client_data_json.clone(),
            assertion.signature_compact.clone(),
        )
        .expect("assertion input")
    }

    /// A verified presence for `entry` under `policy`, signed by
    /// `authenticator`: issue, sign, verify.
    ///
    /// # Panics
    ///
    /// Panics when any step refuses.
    #[must_use]
    pub fn presence_by(
        &self,
        entry: &PendingApproval,
        policy: &VerifiedPolicy,
        authenticator: &TestAuthenticator,
    ) -> VerifiedPresence {
        let pending = self.challenge(entry, policy);
        let assertion = Self::sign(authenticator, &pending);
        verify_presence(
            pending,
            Self::input(&assertion),
            crate::timefmt::now_unix_ms().expect("clock"),
            Instant::now(),
        )
        .expect("verified presence")
    }

    /// [`Self::presence_by`] with the fixture credential.
    #[must_use]
    pub fn presence(&self, entry: &PendingApproval, policy: &VerifiedPolicy) -> VerifiedPresence {
        self.presence_by(entry, policy, &fixture_authenticator())
    }

    /// Inserts `entry` into the fixture store, consents to it through the
    /// production attester with a verified presence under the current
    /// policy, and returns the store and the recorded attestation.
    ///
    /// # Panics
    ///
    /// Panics when any step refuses.
    #[must_use]
    pub fn consent(&self, entry: &PendingApproval) -> (PendingApprovalStore, Option<String>) {
        self.consent_with(entry, |policy| self.presence(entry, policy))
    }

    /// Inserts `entry` into the fixture store, consents to it through the
    /// production attester with the standard authorization of `approver` on
    /// `surface`, and returns the store and the recorded attestation. The
    /// consent carries no presence.
    ///
    /// The binding is that of an unprotected testnet profile with the fixture's
    /// name, because the attester refuses standard consent for the fixture's
    /// own binding.
    ///
    /// # Panics
    ///
    /// Panics when any step refuses.
    #[must_use]
    pub fn standard_consent(
        &self,
        entry: &PendingApproval,
        approver: &AttestedApprover,
        surface: Surface,
    ) -> (PendingApprovalStore, Option<String>) {
        let binding = super::fixtures::standard_binding(&self.name);
        self.attest(
            entry,
            &binding,
            surface,
            ConsentAuthorization::Standard(approver),
        )
    }

    /// Consents to `entry` with the presence that `presence_for` verifies
    /// under the current policy.
    fn consent_with(
        &self,
        entry: &PendingApproval,
        presence_for: impl FnOnce(&VerifiedPolicy) -> VerifiedPresence,
    ) -> (PendingApprovalStore, Option<String>) {
        let policy = self.current_policy();
        let presence = presence_for(&policy);
        let authorization = ConsentAuthorization::Presence {
            presence,
            policy: &policy,
        };
        self.attest(entry, &self.binding(), Surface::Cli, authorization)
    }

    /// Inserts `entry` into the fixture store and consents to it through the
    /// production attester. Returns the store and the recorded attestation.
    fn attest(
        &self,
        entry: &PendingApproval,
        binding: &AttestationBinding<'_>,
        surface: Surface,
        authorization: ConsentAuthorization<'_>,
    ) -> (PendingApprovalStore, Option<String>) {
        let mut store = PendingApprovalStore::open(self.store_path()).expect("fixture store");
        store
            .insert(entry.clone(), crate::timefmt::now_unix_ms().expect("clock"))
            .expect("insert entry");
        let mut writer = self.audit_writer();
        attest_and_persist(
            &mut store,
            entry,
            &ATTESTATION_KEY,
            binding,
            surface,
            ConsentAudit::Writer(&mut writer),
            authorization,
            |_, _| Err("no toolset grant in a fixture consent".to_owned()),
        )
        .expect("fixture consent");
        let recorded = store
            .get(&entry.approval_nonce)
            .and_then(|stored| stored.attestation_blob_b64.clone());
        (store, recorded)
    }
}
