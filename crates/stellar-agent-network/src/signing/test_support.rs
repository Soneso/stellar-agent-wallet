//! Shared protected-testnet Soroban fixture for signing-boundary tests.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "unit tests; a failed setup is a failed test"
)]

use std::time::Duration;

use base64::Engine as _;
use sha2::{Digest as _, Sha256};
use stellar_agent_core::approval::protected_fixtures::{
    ALLOWED_DESTINATION, ENABLEMENT_NONCE, ProtectedConsentFixture, set_fixture_oracle,
};
use stellar_agent_core::approval::subject::{
    approval_subject_x402, approval_subject_x402_authenticated, soroban_intent_digest,
};
use stellar_agent_core::approval::witness::{
    ApprovalExpectation, ApprovalWitness, ApprovedKind, verify_approval,
};
use stellar_agent_core::approval::{PendingApproval, process_uid_for_attestation};
use stellar_agent_core::asset_id::CanonicalAsset;
use stellar_agent_core::policy::v1::{ActionKind, ValueClass, ValueLeg};
use stellar_agent_core::policy::{McpToolRegistration, ToolDescriptor, ToolValueKind};
use stellar_agent_core::profile::ProtectionSetting;
use stellar_agent_core::profile::caip2::{Caip2, TESTNET_PASSPHRASE};
use stellar_agent_core::profile::name::{ProfileNameSource, ResolvedProfileName};
use stellar_agent_core::profile::schema::{Profile, signer_identity_entry_ref};
use stellar_agent_core::profile::signer_identity::SignerIdentityRecord;
use stellar_agent_core::protected::decision::{
    EvaluationScope, ProtectedDecision, ProtectedEvaluationRequest, evaluate_protected,
};
use stellar_agent_core::protected::enablement::{EnablementRecord, verify_enablement};
use stellar_agent_core::protected::verified_policy::VerifiedPolicy;
use stellar_agent_soroban_auth::{AuthCredentialsVersion, build_auth_preimage};
use stellar_agent_test_support::EchoIdResponder;
use stellar_agent_test_support::signed_envelope::{
    SignedTestEnvelope, get_network_result, public_key_for_seed,
};
use stellar_agent_test_support::webauthn::fixture_authenticator;
use stellar_xdr::{
    ContractId, Hash, HashIdPreimage, Int128Parts, InvokeContractArgs, ScAddress, ScVal,
    SorobanAuthorizedFunction, SorobanAuthorizedInvocation, Uint256, VecM,
};

use crate::checked::audit_readiness::AuditReadiness;
use crate::checked::authority::ProtectedAuthority;
use crate::checked::authorization::{Authorization, SorobanIntent as IntentUse};
use crate::checked::message::{MessageFacts, MessageUseReceipt};
use crate::checked::resolve::{
    MessageSignRequest, SorobanIntent as ResolveSorobanIntent, SorobanIntentRequest,
    consume_message_sign, resolve_message_sign, resolve_soroban_intent,
};
use crate::checked::{CheckedConsumer, MessageDomain};
use crate::clock::TestClockGuard;
use crate::keyring::{EnrolledRole, EnrolledSigner, enrolled_signer};
use crate::policy_state::{
    ApprovalRecorder, BusinessId, ConsentPayload, ConsentRow, OpenOutcome, OpenRequest,
    OperationAudit, OperationKind, OperationLink, OperationRecorder, OperationTool,
    PendingApprovalFacts, PersistedWindowStore,
};
use crate::{CheckedEndpointFlags, CheckedWriteContext, NetworkContext, StellarRpcClient, Testnet};

/// Deterministic signing seed enrolled by [`TestnetSorobanFixture`].
pub const TESTNET_SIGNER_SEED: [u8; 32] = [0x2a; 32];
pub(crate) const TESTNET_EPHEMERAL: [u8; 32] = [0x7e; 32];
/// Home domain bound by the authenticated Testnet payment fixture.
pub const TESTNET_HOME_DOMAIN: &str = "merchant.example.com";
pub(crate) const TESTNET_EXPIRATION_LEDGER: u32 = 1_060;

pub(crate) fn network_id(passphrase: &str) -> [u8; 32] {
    Sha256::digest(passphrase.as_bytes()).into()
}

pub(crate) fn account_of(key: [u8; 32]) -> ScAddress {
    ScAddress::Account(stellar_xdr::AccountId(
        stellar_xdr::PublicKey::PublicKeyTypeEd25519(Uint256(key)),
    ))
}

pub(crate) struct NoopAudit;

impl OperationAudit for NoopAudit {
    fn append(&mut self, _: stellar_agent_core::audit_log::AuditEntry) -> Result<(), String> {
        Ok(())
    }
}

pub(crate) fn signer_pubkey() -> [u8; 32] {
    public_key_for_seed(TESTNET_SIGNER_SEED)
}

pub(crate) fn protect_testnet_profile(name: &str, p: &mut Profile) {
    let audit_path = p.audit_log_path.clone();
    *p = Profile::builder_testnet_named(
        name,
        &format!("stellar-agent-signer-{name}"),
        &stellar_strkey::ed25519::PublicKey(signer_pubkey()).to_string(),
        "nonce",
        "default",
    )
    .protections(ProtectionSetting::MainnetEquivalent)
    .rpc_url("https://rpc.example.invalid")
    .build();
    p.audit_log_path = audit_path;
    set_fixture_oracle(p);
}

pub(crate) fn checked_context(f: &ProtectedConsentFixture) -> CheckedWriteContext<Testnet> {
    NetworkContext::testnet_write(
        f.profile(),
        &ResolvedProfileName::from_flag(f.name()),
        &f.home().join("profiles"),
        CheckedEndpointFlags::default(),
    )
    .unwrap()
}

pub(crate) fn verify_fixture_enablement(
    f: &ProtectedConsentFixture,
    policy: &VerifiedPolicy,
) -> EnablementRecord {
    verify_enablement(
        policy,
        f.name(),
        ProfileNameSource::Flag,
        f.profile(),
        &f.home().join("profiles"),
        &|_| Ok(ENABLEMENT_NONCE.into()),
    )
    .unwrap()
}

pub(crate) fn enroll_agent(f: &ProtectedConsentFixture) -> EnrolledSigner {
    let owner = ed25519_dalek::SigningKey::from_bytes(&[11; 32]);
    let entry = signer_identity_entry_ref(&f.profile().mcp_signer_default);
    let record =
        SignerIdentityRecord::signed_for_test(signer_pubkey(), f.name(), f.profile(), &owner);
    crate::keyring::write_keyring_string(&entry, &record.render().unwrap()).unwrap();
    enrolled_signer(
        f.name(),
        &f.home().join("profiles"),
        f.profile(),
        EnrolledRole::Agent,
        &signer_pubkey(),
        &owner.verifying_key().to_bytes(),
    )
    .unwrap()
}

pub(crate) fn audit_proof(f: &ProtectedConsentFixture) -> AuditReadiness {
    crate::keyring::load_or_mint_secret_32(&f.profile().audit_log_hash_chain_key_id).unwrap();
    crate::checked::audit_readiness::audit_readiness(f.profile(), f.name()).unwrap()
}

pub(crate) async fn mock_testnet_server(source: &SignedTestEnvelope) -> wiremock::MockServer {
    use wiremock::matchers::{body_partial_json, method};
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(method("POST"))
        .and(body_partial_json(
            serde_json::json!({"method": "getNetwork"}),
        ))
        .respond_with(EchoIdResponder::new(get_network_result(TESTNET_PASSPHRASE)))
        .mount(&server)
        .await;
    wiremock::Mock::given(method("POST"))
        .and(body_partial_json(
            serde_json::json!({"method": "getLedgerEntries"}),
        ))
        .respond_with(EchoIdResponder::new(source.ledger_entries_result()))
        .mount(&server)
        .await;
    server
}

pub(crate) fn testnet_descriptor(name: &'static str) -> ToolDescriptor {
    let mut tool = ToolDescriptor::from_registration(&McpToolRegistration {
        name,
        destructive_hint: true,
        read_only_hint: false,
        chain_id_required: true,
        value_kind: ToolValueKind::MovesValue,
    });
    tool.chain_id = Caip2::Testnet.caip2_str().to_owned();
    tool
}

/// The native Stellar Asset Contract id on Testnet.
///
/// # Panics
///
/// Panics if the native SAC contract address cannot be derived.
pub fn native_testnet_sac() -> [u8; 32] {
    let id = CanonicalAsset::Native
        .sac_contract_id(TESTNET_PASSPHRASE)
        .unwrap();
    stellar_strkey::Contract::from_string(&id).unwrap().0
}

pub(crate) fn transfer_invocation(
    contract: [u8; 32],
    from: ScAddress,
    to: ScAddress,
    amount_lo: u64,
) -> SorobanAuthorizedInvocation {
    SorobanAuthorizedInvocation {
        function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
            contract_address: ScAddress::Contract(ContractId(Hash(contract))),
            function_name: "transfer".try_into().unwrap(),
            args: vec![
                ScVal::Address(from),
                ScVal::Address(to),
                ScVal::I128(Int128Parts {
                    hi: 0,
                    lo: amount_lo,
                }),
            ]
            .try_into()
            .unwrap(),
        }),
        sub_invocations: VecM::default(),
    }
}

/// Protected-testnet Soroban intent fixture for both consumers, approval
/// and policy authorities, and native SAC or non-native token contracts.
/// For authenticated payments, [`Self::new`] consumes a message authorization.
/// [`Self::before_message`] leaves that step to the test.
pub struct TestnetSorobanFixture {
    pub(crate) f: ProtectedConsentFixture,
    _server: wiremock::MockServer,
    /// The context identifies the checked testnet profile.
    pub context: CheckedWriteContext<Testnet>,
    pub(crate) client: StellarRpcClient,
    /// This policy covers the fixture payment.
    pub policy: VerifiedPolicy,
    /// This record binds the policy to the profile.
    pub enablement: EnablementRecord,
    pub(crate) agent: EnrolledSigner,
    /// The store records authorization use.
    pub store: PersistedWindowStore,
    pub(crate) root: SorobanAuthorizedInvocation,
    pub(crate) consumer: CheckedConsumer,
    pub(crate) use_approval: bool,
    pub(crate) proof: ApprovalWitness,
    pub(crate) decision: ProtectedDecision,
    /// The link identifies the operation and its attempt.
    pub link: OperationLink,
    pub(crate) receipt: Option<MessageUseReceipt<Testnet>>,
    pub(crate) nonce: i64,
    pub(crate) expiration_ledger: u32,
    /// Guard holding the test clock override for the fixture lifetime.
    pub clock: TestClockGuard,
    /// Timestamp in Unix milliseconds pinned on [`Self::clock`].
    pub now: u64,
}

impl TestnetSorobanFixture {
    /// Builds a protected-testnet Soroban intent fixture.
    ///
    /// # Panics
    ///
    /// Panics if fixture setup, keyring enrollment, consent verification, or
    /// mock server startup fails.
    pub async fn new(
        label: &str,
        consumer: CheckedConsumer,
        use_approval: bool,
        contract: [u8; 32],
        nonce: i64,
    ) -> Self {
        let mut fixture =
            Self::before_message(label, consumer, use_approval, contract, nonce).await;
        if consumer == CheckedConsumer::X402Authenticated {
            fixture.receipt = Some(fixture.produce_message_receipt(&fixture.message_facts()));
        }
        fixture
    }

    /// Use this constructor to run the SEP-10 gate with an unused approval.
    ///
    /// # Panics
    /// This constructor panics on the same setup failures as [`Self::new`].
    pub async fn before_message(
        label: &str,
        consumer: CheckedConsumer,
        use_approval: bool,
        contract: [u8; 32],
        nonce: i64,
    ) -> Self {
        let authenticated = consumer == CheckedConsumer::X402Authenticated;
        let tool = if authenticated {
            "stellar_x402_authenticated_payment"
        } else {
            "stellar_x402_create_payment"
        };
        let f = ProtectedConsentFixture::with_profile(label, |p| {
            protect_testnet_profile(label, p);
        });
        let now = stellar_agent_core::timefmt::now_unix_ms().unwrap();
        let source = SignedTestEnvelope::builder(TESTNET_SIGNER_SEED)
            .network_passphrase(TESTNET_PASSPHRASE)
            .time_bounds(0, now / 1000 + 100)
            .amount_stroops(10)
            .sequence(2)
            .unsigned()
            .build();
        let mut raw = f
            .policy_body(2, &[&fixture_authenticator()])
            .replace(ALLOWED_DESTINATION, source.destination())
            .replace("stellar_pay", tool);
        if contract != native_testnet_sac() {
            let token = stellar_strkey::Contract(contract).to_string().to_string();
            raw = raw.replace("\"native\"", &format!("\"{token}\"")).replace(
                "native = \"10000000000\"",
                &format!("\"{token}\" = \"10000000000\""),
            );
        }
        if !use_approval {
            let approving =
                "decision = \"require_approval\"\nallow_opaque_signing = false\nttl_secs = 3600";
            raw = raw.replacen(
                approving,
                "decision = \"allow\"\nallow_opaque_signing = false",
                1,
            );
        }
        f.write_signed(&raw);
        let policy = f.current_policy();
        let enablement = verify_fixture_enablement(&f, &policy);
        let server = mock_testnet_server(&source).await;
        let context = checked_context(&f)
            .with_test_transport_routes(&[("rpc.example.invalid", &server.uri())]);
        let client = context.primary_client().unwrap();
        let agent = enroll_agent(&f);
        let key = &f.profile().policy_window_state_key_id;
        crate::keyring::rotate_keyring_secret_32(&key.service, &key.account).unwrap();
        let store = PersistedWindowStore::at_path(f.home().join("soroban-payload-window"));
        let dest_pk = stellar_strkey::ed25519::PublicKey::from_string(source.destination())
            .unwrap()
            .0;
        let root = transfer_invocation(
            contract,
            account_of(agent.public_key()),
            account_of(dest_pk),
            10,
        );
        let net_id = network_id(TESTNET_PASSPHRASE);
        let home_domain = authenticated.then_some(TESTNET_HOME_DOMAIN);
        let entry = PendingApproval::new_x402_pending(
            &net_id,
            &root,
            home_domain.map(str::to_owned),
            process_uid_for_attestation().unwrap(),
            600_000,
        )
        .unwrap();
        let (inbox, blob) = f.consent(&entry);
        let blob = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(blob.unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let now = stellar_agent_core::timefmt::now_unix_ms().unwrap();
        let digest = soroban_intent_digest(&net_id, &root).unwrap();
        let proof = verify_approval(
            &inbox,
            f.profile(),
            f.name(),
            &entry.approval_nonce,
            &blob,
            &ApprovalExpectation {
                kind: ApprovedKind::X402Payment,
                subject: home_domain.map_or_else(
                    || approval_subject_x402(&digest),
                    |domain| approval_subject_x402_authenticated(&digest, domain),
                ),
            },
            &policy,
            now,
        )
        .unwrap();
        let clock = crate::clock::set_now_ms_for_test(now);
        let recorded_entry = inbox.get(&entry.approval_nonce).unwrap();
        let ttl = proof.expires_at_ms() - proof.created_at_ms();
        let OpenOutcome::New(handle) =
            OperationRecorder::new(&store, f.profile(), &mut NoopAudit, "open")
                .open(&OpenRequest {
                    business_id: Some(BusinessId::parse(proof.nonce()).unwrap()),
                    tool: OperationTool::CliPay,
                    kind: OperationKind::Pay,
                    intent: crate::operation_entry::envelope_slot(&[1; 32], "", 0),
                    envelope_xdr: None,
                    prepared_decision: None,
                    rule_ttl_ms: Some(ttl),
                })
                .unwrap()
        else {
            panic!("expected new approval operation")
        };
        let mut rows = NoopAudit;
        let mut recorder = ApprovalRecorder::new(&store, f.profile(), &mut rows, "approval");
        let view = recorder
            .open_pending(
                handle.id(),
                &PendingApprovalFacts {
                    nonce: proof.nonce().into(),
                    kind: proof.kind(),
                    subject_kind: proof.subject_kind(),
                    subject: proof.subject(),
                    intent_digest: [1; 32],
                    created_at_ms: proof.created_at_ms(),
                    waiting_expires_at_ms: proof.expires_at_ms(),
                    rule_ttl_ms: ttl,
                },
                stellar_agent_core::audit_log::PolicyDecision::RequireApproval,
            )
            .unwrap();
        let consent_blob = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(recorded_entry.attestation_blob_b64.as_ref().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        recorder
            .record_consent(
                view.record.id,
                &proof,
                &ConsentPayload::new(
                    consent_blob,
                    recorded_entry.mainnet_presence.clone().unwrap(),
                    recorded_entry.process_uid.clone(),
                    ConsentRow::Written,
                ),
            )
            .unwrap();
        let link = OperationLink {
            operation_id: handle.id(),
            attempt_index: 1,
        };
        let asset = stellar_strkey::Contract(contract).to_string().to_string();
        let decision = evaluate_protected(
            &policy,
            if authenticated {
                EvaluationScope::X402Authenticated {
                    home_domain: TESTNET_HOME_DOMAIN.to_owned(),
                    tool: tool.to_owned(),
                }
            } else {
                EvaluationScope::Classic
            },
            now,
            ProtectedEvaluationRequest {
                chain_id: Caip2::Testnet.caip2_str(),
                tool: &testnet_descriptor(tool),
                args: &serde_json::json!({"chain_id": Caip2::Testnet.caip2_str()}),
                profile: context.profile(),
                value: Some(ValueClass::single(ValueLeg {
                    kind: ActionKind::X402Payment,
                    amount: Some(10),
                    asset: Some(asset),
                    destination: Some(source.destination().to_owned()),
                })),
                account_view: None,
                identity_view: None,
                counterparty_cache: None,
                sep10_sessions: None,
                sep45_sessions: None,
            },
        )
        .unwrap();
        Self {
            f,
            _server: server,
            context,
            client,
            policy,
            enablement,
            agent,
            store,
            root,
            consumer,
            use_approval,
            proof,
            decision,
            link,
            receipt: None,
            nonce,
            expiration_ledger: TESTNET_EXPIRATION_LEDGER,
            clock,
            now,
        }
    }

    /// This method derives authority from the decision and any required approval.
    ///
    /// # Panics
    /// It panics if the fixture decision and witness disagree.
    pub fn authority(&self) -> ProtectedAuthority<'_> {
        let witness = self.use_approval.then_some(&self.proof);
        ProtectedAuthority::from_decision(&self.decision, witness).unwrap()
    }

    /// This method returns the testnet payment intent that the fixture covers.
    pub fn intent(&self) -> ResolveSorobanIntent<'_> {
        ResolveSorobanIntent {
            consumer: self.consumer,
            root_invocation: &self.root,
            network_id: network_id(TESTNET_PASSPHRASE),
        }
    }

    pub(crate) fn message_facts(&self) -> MessageFacts {
        MessageFacts {
            domain: MessageDomain {
                home_domain: TESTNET_HOME_DOMAIN.to_owned(),
                web_auth_domain: "auth.anchor.example.com".to_owned(),
                server_key: [0x5e; 32],
            },
            content_digest: [1; 32],
            ephemeral_public_key: TESTNET_EPHEMERAL,
        }
    }

    /// Mints and consumes a Testnet message authorization for the supplied challenge facts.
    ///
    /// # Panics
    ///
    /// Panics if the fixture cannot authorize or consume the message.
    pub fn produce_message_receipt(&self, facts: &MessageFacts) -> MessageUseReceipt<Testnet> {
        let intent = self.intent();
        let authority = self.authority();
        let auth = resolve_message_sign(MessageSignRequest {
            approval_operation: self.use_approval.then_some(self.link.operation_id),
            context: &self.context,
            consumer: CheckedConsumer::X402Authenticated,
            intent: &intent,
            message: facts,
            policy: &self.policy,
            enablement: &self.enablement,
            authority: &authority,
            audit: audit_proof(&self.f),
            store: &self.store,
        })
        .unwrap();
        consume_message_sign(&self.context, auth, &self.store).unwrap()
    }

    /// Resolves a checked Testnet Soroban intent authorization from this fixture.
    ///
    /// # Panics
    ///
    /// Panics if intent resolution fails.
    pub async fn resolve_intent(&self) -> Authorization<Testnet, IntentUse> {
        let intent = self.intent();
        let authority = self.authority();
        resolve_soroban_intent(SorobanIntentRequest {
            context: &self.context,
            intent: &intent,
            nonce: self.nonce,
            signature_expiration_ledger: self.expiration_ledger,
            client: &self.client,
            probe_deadline: Duration::from_secs(5),
            witness: None,
            signer: &self.agent,
            policy: &self.policy,
            enablement: &self.enablement,
            authority: &authority,
            audit: audit_proof(&self.f),
            store: &self.store,
            authenticated: self.receipt.as_ref(),
            operation: self.use_approval.then_some(self.link),
        })
        .await
        .unwrap()
    }

    /// Builds the matching Soroban authorization preimage for `version`.
    pub fn preimage(&self, version: AuthCredentialsVersion) -> HashIdPreimage {
        build_auth_preimage(
            version,
            network_id(TESTNET_PASSPHRASE),
            self.nonce,
            self.expiration_ledger,
            &account_of(self.agent.public_key()),
            self.root.clone(),
        )
    }
}
