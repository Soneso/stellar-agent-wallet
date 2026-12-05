//! Soroban intent resolution, consumption, submission derivation and payload
//! release on protected Testnet through the public resolver entries, in both
//! builds.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test assertions"
)]

use super::final_tests::{
    CONSUMER_EPHEMERAL, CONSUMER_HOME_DOMAIN, CONSUMER_SIGNER_SEED, audit, checked,
    consumer_protect, consumer_signer, enabled, retain, testnet_server,
};
use super::*;
use crate::Testnet;
use crate::keyring::EnrolledRole;
use crate::mainnet::{MainnetPrecondition as P, authorization::SorobanIntent as IntentUse};
use base64::Engine as _;
use stellar_agent_core::{
    approval::{
        PendingApproval,
        mainnet_fixtures::{ALLOWED_DESTINATION, ENABLEMENT_NONCE, MainnetConsentFixture},
        process_uid_for_attestation,
        subject::{
            approval_subject_classic, approval_subject_x402, approval_subject_x402_authenticated,
            root_invocation_digest, soroban_intent_digest,
        },
        witness::{ApprovalExpectation, ApprovalWitness, verify_approval},
    },
    mainnet::decision::{
        EvaluationScope, MainnetDecision, MainnetEvaluationRequest, evaluate_mainnet,
    },
    policy::v1::{ActionKind, ValueClass, ValueLeg},
    profile::caip2::Caip2,
};
use stellar_agent_test_support::{
    signed_envelope::SignedTestEnvelope, webauthn::fixture_authenticator,
};
use stellar_xdr::{
    AccountId, ContractId, Hash, HostFunction, Int128Parts, InvokeContractArgs,
    InvokeHostFunctionOp, Limits, MuxedEd25519Account, Operation, OperationBody, PublicKey,
    ReadXdr as _, ScAddress, ScVal, SorobanAddressCredentials, SorobanAuthorizationEntry,
    SorobanAuthorizedFunction, SorobanAuthorizedInvocation, SorobanCredentials,
    TransactionEnvelope, Uint256, WriteXdr as _,
};

/// The nonce of the entry every intent in this module is resolved for.
const NONCE: i64 = 41;
/// The signature expiration ledger of that entry.
const EXPIRATION_LEDGER: u32 = 1_060;
/// The token contract of a non-native payment.
const TOKEN: [u8; 32] = [3; 32];
const CREATE_TOOL: &str = "stellar_x402_create_payment";
const AUTHENTICATED_TOOL: &str = "stellar_x402_authenticated_payment";

fn refused<T: std::fmt::Debug>(result: Result<T, MainnetAuthorizationError>) -> P {
    match result {
        Err(MainnetAuthorizationError::Refused(precondition)) => precondition,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

/// `SHA-256` of the Testnet passphrase, computed here so the resolver's own
/// network id derivation is under test.
fn testnet_network_id() -> [u8; 32] {
    use sha2::{Digest as _, Sha256};
    Sha256::digest(Caip2::Testnet.network_passphrase().as_bytes()).into()
}

/// The x402 tool descriptor on protected Testnet, built here so the
/// resolver's own descriptor is under test.
fn testnet_descriptor(tool: &'static str) -> stellar_agent_core::policy::ToolDescriptor {
    use stellar_agent_core::policy::{McpToolRegistration, ToolDescriptor, ToolValueKind};
    let mut descriptor = ToolDescriptor::from_registration(&McpToolRegistration {
        name: tool,
        destructive_hint: true,
        read_only_hint: false,
        chain_id_required: true,
        value_kind: ToolValueKind::MovesValue,
    });
    descriptor.chain_id = "stellar:testnet".to_owned();
    descriptor
}

fn account(key: [u8; 32]) -> ScAddress {
    ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(key))))
}

fn amount(lo: u64) -> Int128Parts {
    Int128Parts { hi: 0, lo }
}

/// A token transfer of `value` from `from` to `to`, without sub-invocations.
fn transfer(
    contract: [u8; 32],
    from: ScAddress,
    to: ScAddress,
    value: Int128Parts,
) -> SorobanAuthorizedInvocation {
    SorobanAuthorizedInvocation {
        function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
            contract_address: ScAddress::Contract(ContractId(Hash(contract))),
            function_name: "transfer".try_into().unwrap(),
            args: vec![ScVal::Address(from), ScVal::Address(to), ScVal::I128(value)]
                .try_into()
                .unwrap(),
        }),
        sub_invocations: vec![].try_into().unwrap(),
    }
}

/// The contract of the native asset on protected Testnet.
fn native_sac() -> [u8; 32] {
    let id = stellar_agent_core::asset_id::CanonicalAsset::Native
        .sac_contract_id(Caip2::Testnet.network_passphrase())
        .unwrap();
    stellar_strkey::Contract::from_string(&id).unwrap().0
}

/// A protected Testnet x402 payment of 10 units: a signed policy whose rule
/// matches only `stellar:testnet` for the consumer's tool, the enablement,
/// a local endpoint that serves the network and the payer account, the
/// enrolled agent, a store with the retained consent of the operator's
/// approval and, for an authenticated payment, the used message record the
/// payment continues.
struct Payment {
    f: MainnetConsentFixture,
    source: SignedTestEnvelope,
    server: wiremock::MockServer,
    context: CheckedWriteContext<Testnet>,
    client: StellarRpcClient,
    policy: VerifiedPolicy,
    enablement: EnablementRecord,
    agent: EnrolledSigner,
    store: PersistedWindowStore,
    root: SorobanAuthorizedInvocation,
    consumer: MainnetConsumer,
    proof: ApprovalWitness,
    decision: MainnetDecision,
    link: OperationLink,
    receipt: Option<MessageUseReceipt<Testnet>>,
    _clock: crate::clock::TestClockGuard,
    now: u64,
}

impl Payment {
    async fn new(label: &str, consumer: MainnetConsumer) -> Self {
        Self::of(label, consumer, TOKEN).await
    }

    async fn of(label: &str, consumer: MainnetConsumer, contract: [u8; 32]) -> Self {
        let authenticated = consumer == MainnetConsumer::X402Authenticated;
        let f = MainnetConsentFixture::with_profile(label, |p| consumer_protect(label, p));
        let start = stellar_agent_core::timefmt::now_unix_ms().unwrap();
        let source = SignedTestEnvelope::builder(CONSUMER_SIGNER_SEED)
            .network_passphrase(Caip2::Testnet.network_passphrase())
            .time_bounds(0, start / 1000 + 100)
            .amount_stroops(10)
            .sequence(2)
            .unsigned()
            .build();
        let tool = if authenticated {
            AUTHENTICATED_TOOL
        } else {
            CREATE_TOOL
        };
        let mut raw = f
            .policy_body(2, &[&fixture_authenticator()])
            .replace(ALLOWED_DESTINATION, source.destination())
            .replace("stellar_pay", tool);
        if contract != native_sac() {
            let token = stellar_strkey::Contract(contract).to_string().to_string();
            raw = raw.replace("\"native\"", &format!("\"{token}\"")).replace(
                "native = \"10000000000\"",
                &format!("\"{token}\" = \"10000000000\""),
            );
        }
        // The fixture's protected Testnet body matches only the actual chain.
        assert!(raw.contains(&format!("tool = \"{tool}\", chain = \"stellar:testnet\"")));
        assert!(!raw.contains("stellar:mainnet"));
        f.write_signed(&raw);
        let policy = f.current_policy();
        let enablement = enabled(&f, &policy, ENABLEMENT_NONCE);
        let server = testnet_server(&source).await;
        let context =
            checked(&f).with_test_transport_routes(&[("rpc.example.invalid", &server.uri())]);
        let client = context.primary_client().unwrap();
        let agent = consumer_signer(&f, EnrolledRole::Agent);
        let key = &f.profile().policy_window_state_key_id;
        crate::keyring::rotate_keyring_secret_32(&key.service, &key.account).unwrap();
        let store = PersistedWindowStore::at_path(f.home().join("soroban-window"));
        let destination = stellar_strkey::ed25519::PublicKey::from_string(source.destination())
            .unwrap()
            .0;
        let root = transfer(
            contract,
            account(agent.public_key()),
            account(destination),
            amount(10),
        );
        let network = testnet_network_id();
        let home_domain = authenticated.then_some(CONSUMER_HOME_DOMAIN);
        let entry = PendingApproval::new_x402_pending(
            &network,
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
        let digest = soroban_intent_digest(&network, &root).unwrap();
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
        let link = retain(
            &f,
            &store,
            &proof,
            inbox.get(&entry.approval_nonce).unwrap(),
            None,
        );
        let asset = stellar_strkey::Contract(contract).to_string().to_string();
        let decision = evaluate_mainnet(
            &policy,
            if authenticated {
                EvaluationScope::X402Authenticated {
                    home_domain: CONSUMER_HOME_DOMAIN.to_owned(),
                    tool: tool.to_owned(),
                }
            } else {
                EvaluationScope::Classic
            },
            now,
            MainnetEvaluationRequest {
                chain_id: context.chain().caip2_str(),
                tool: &testnet_descriptor(tool),
                args: &serde_json::json!({"chain_id": context.chain().caip2_str()}),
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
        let mut payment = Self {
            f,
            source,
            server,
            context,
            client,
            policy,
            enablement,
            agent,
            store,
            root,
            consumer,
            proof,
            decision,
            link,
            receipt: None,
            _clock: clock,
            now,
        };
        if authenticated {
            payment.receipt = Some(payment.message_receipt());
        }
        payment
    }

    /// The message facts of the authenticated payment's SEP-10 challenge.
    fn message_facts(home_domain: &str) -> MessageFacts {
        MessageFacts {
            domain: crate::mainnet::MessageDomain {
                home_domain: home_domain.to_owned(),
                web_auth_domain: "auth.anchor.example.com".to_owned(),
                server_key: [0x5e; 32],
            },
            content_digest: [1; 32],
            ephemeral_public_key: CONSUMER_EPHEMERAL,
        }
    }

    /// The receipt of the message record the authenticated payment
    /// continues, minted under the payment's approval and consumed in the
    /// payment's store, with the header the checked context assembles.
    fn message_receipt(&self) -> MessageUseReceipt<Testnet> {
        use crate::mainnet::{
            AuthorizationDomain, RecomputedFacts,
            digest::{content_digest, entries_digest},
        };
        use crate::policy_state::ConsumptionBinding;
        let facts = Self::message_facts(CONSUMER_HOME_DOMAIN);
        let audit = audit(&self.f);
        let request = self.message_request(&facts, &audit);
        let minted = self
            .store
            .mint_authorization(self.context.profile(), &request)
            .unwrap();
        let header = self.message_header(&request, minted, audit);
        let expect = header.consume_expect(
            request.binding.clone(),
            &RecomputedFacts {
                content_digest: content_digest(AuthorizationDomain::Message, &facts.content_digest),
                entries_digest: entries_digest(&[]),
                audit: header.audit.fresh_facts().unwrap(),
            },
        );
        self.store
            .consume_authorization(
                self.context.profile(),
                header.id,
                &expect,
                &ConsumptionBinding::Message {
                    domain: facts.domain.clone(),
                    content_digest: facts.content_digest,
                    ephemeral_public_key: facts.ephemeral_public_key,
                },
            )
            .unwrap();
        crate::mainnet::message::tests::storage_receipt(header, facts)
    }

    /// A receipt over the payment's used message record with one fault
    /// injected by `edit` into its header or facts.
    fn faulted_receipt(
        &self,
        edit: impl FnOnce(&mut crate::mainnet::authorization::Header<Testnet>, &mut MessageFacts),
    ) -> MessageUseReceipt<Testnet> {
        let used = self.receipt.as_ref().unwrap();
        let mut facts = Self::message_facts(used.home_domain());
        let audit = audit(&self.f);
        let request = self.message_request(&facts, &audit);
        let mut header = self.message_header(
            &request,
            crate::policy_state::MintedRecord {
                id: used.id(),
                issued_at_ms: used.header().issued_at_ms,
                expires_at_ms: used.header().expires_at_ms,
                bindings_digest: used.header().bindings_digest,
                reservation: None,
            },
            audit,
        );
        edit(&mut header, &mut facts);
        crate::mainnet::message::tests::storage_receipt(header, facts)
    }

    fn message_header(
        &self,
        request: &crate::policy_state::MintRequest,
        minted: crate::policy_state::MintedRecord,
        audit: AuditReadiness,
    ) -> crate::mainnet::authorization::Header<Testnet> {
        crate::mainnet::authorization::Header::assemble(
            &self.context,
            &self.store,
            request,
            minted,
            None,
            crate::mainnet::authorization::SignerBinding {
                public_key: CONSUMER_EPHEMERAL,
                role: crate::mainnet::SignerRole::Sep10Ephemeral,
            },
            *self.enablement.nonce_digest(),
            None,
            audit,
        )
        .unwrap()
    }

    /// The message mint request the authenticated payment's approval admits.
    fn message_request(
        &self,
        facts: &MessageFacts,
        audit: &AuditReadiness,
    ) -> crate::policy_state::MintRequest {
        use crate::mainnet::digest::BindingFacts;
        use crate::policy_state::{DomainBinding, MintAuthority, MintRequest};
        let MainnetAuthority::Approval(approval) = self.authority() else {
            unreachable!("the payment proceeds under the operator's approval")
        };
        let binding = DomainBinding::Message {
            domain: facts.domain.clone(),
            content_digest: facts.content_digest,
            ephemeral_public_key: facts.ephemeral_public_key,
        };
        MintRequest {
            pair_policy: stellar_agent_core::profile::receipt::PairExclusionPolicy::Checked,
            intent_digest: None,
            predecessor: None,
            approval_operation: Some(self.link.operation_id),
            chain: self.context.chain(),
            binding,
            consumer: MainnetConsumer::X402Authenticated,
            policy_sequence: self.policy.sequence(),
            policy_digest: self.policy.digest(),
            authority: MintAuthority::Approval {
                nonce: approval.witness().nonce().to_owned(),
                expires_at_ms: approval.expires_at_ms(),
            },
            chain_deadline_ms: None,
            restriction_end_ms: None,
            authorization_ttl_ms: 120_000,
            bindings: BindingFacts {
                endpoint: None,
                signer: [1; 32],
                policy: self.policy.fact_digest(),
                enablement: self.enablement.fact_digest(),
                witness: None,
                reservation: None,
                authority: approval.witness().fact_digest(),
                audit: audit.fact_digest(),
                restriction: None,
            },
            holds: vec![],
            parent: None,
            operation: None,
            floor: None,
            native_reservation: None,
        }
    }

    fn authority(&self) -> MainnetAuthority<'_> {
        MainnetAuthority::from_decision(&self.decision, Some(&self.proof)).unwrap()
    }

    fn intent_for<'a>(&self, root: &'a SorobanAuthorizedInvocation) -> SorobanIntent<'a> {
        SorobanIntent {
            consumer: self.consumer,
            root_invocation: root,
            network_id: testnet_network_id(),
        }
    }

    fn request<'a>(
        &'a self,
        intent: &'a SorobanIntent<'a>,
        authority: &'a MainnetAuthority<'a>,
    ) -> SorobanIntentRequest<'a, Testnet> {
        SorobanIntentRequest {
            context: &self.context,
            intent,
            nonce: NONCE,
            signature_expiration_ledger: EXPIRATION_LEDGER,
            client: &self.client,
            probe_deadline: Duration::from_secs(1),
            witness: None,
            signer: &self.agent,
            policy: &self.policy,
            enablement: &self.enablement,
            authority,
            audit: audit(&self.f),
            store: &self.store,
            authenticated: self.receipt.as_ref(),
            operation: Some(self.link),
        }
    }

    async fn resolved(&self) -> Authorization<Testnet, IntentUse> {
        let intent = self.intent_for(&self.root);
        let authority = self.authority();
        resolve_soroban_intent(self.request(&intent, &authority))
            .await
            .unwrap()
    }

    async fn consumed(&self) -> IntentUseReceipt<Testnet> {
        let signed = self.resolved().await.into_signed();
        consume_soroban_intent(
            &self.context,
            signed,
            &self.intent_for(&self.root),
            &self.store,
        )
        .unwrap()
    }

    fn wire(&self) -> serde_json::Value {
        let bytes = std::fs::read(self.store.path()).unwrap();
        serde_json::from_slice(&bytes[32..]).unwrap()
    }

    fn bytes(&self) -> Vec<u8> {
        std::fs::read(self.store.path()).unwrap()
    }

    async fn methods(&self) -> Vec<String> {
        self.server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .map(|request| {
                request.body_json::<serde_json::Value>().unwrap()["method"]
                    .as_str()
                    .unwrap()
                    .to_owned()
            })
            .collect()
    }

    /// Address credentials of the enrolled account under the resolved entry's
    /// nonce and signature expiration ledger.
    fn credentials(&self) -> SorobanAddressCredentials {
        SorobanAddressCredentials {
            address: account(self.agent.public_key()),
            nonce: NONCE,
            signature_expiration_ledger: EXPIRATION_LEDGER,
            signature: ScVal::Void,
        }
    }

    fn entry(&self, credentials: SorobanCredentials) -> SorobanAuthorizationEntry {
        SorobanAuthorizationEntry {
            credentials,
            root_invocation: self.root.clone(),
        }
    }

    /// The final envelope invoking the approved transfer with `entries`.
    fn envelope(&self, entries: &[SorobanAuthorizationEntry]) -> String {
        self.envelope_calling(entries, None)
    }

    /// [`Self::envelope`], invoking `function` instead of `transfer` when given.
    fn envelope_calling(
        &self,
        entries: &[SorobanAuthorizationEntry],
        function: Option<&str>,
    ) -> String {
        let SorobanAuthorizedFunction::ContractFn(args) = &self.root.function else {
            unreachable!()
        };
        let mut args = args.clone();
        if let Some(function) = function {
            args.function_name = function.try_into().unwrap();
        }
        let TransactionEnvelope::Tx(mut tx) =
            TransactionEnvelope::from_xdr_base64(self.source.envelope_xdr(), Limits::none())
                .unwrap()
        else {
            unreachable!()
        };
        tx.tx.operations = vec![Operation {
            source_account: None,
            body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
                host_function: HostFunction::InvokeContract(args),
                auth: entries.to_vec().try_into().unwrap(),
            }),
        }]
        .try_into()
        .unwrap();
        TransactionEnvelope::Tx(tx)
            .to_xdr_base64(Limits::none())
            .unwrap()
    }

    /// Appends an unanchored line to the audit log, so the anchor no
    /// longer covers its tip.
    fn lag_audit_anchor(&self) {
        use std::io::Write as _;
        let mut log = std::fs::OpenOptions::new()
            .append(true)
            .open(&self.f.profile().audit_log_path)
            .unwrap();
        log.write_all(b"{\"unanchored\":true}\n").unwrap();
    }

    /// A second store of the same profile.
    fn other_store(&self) -> PersistedWindowStore {
        PersistedWindowStore::at_path(self.f.home().join("other-window"))
    }
}

/// The intent's evaluation arguments name the checked chain the descriptor
/// names, never a fixed chain.
#[test]
#[serial_test::serial]
fn intent_evaluation_args_name_the_checked_chain() {
    let f = MainnetConsentFixture::with_profile("soroban-args", |p| {
        consumer_protect("soroban-args", p);
    });
    let context = checked(&f);
    assert_eq!(
        enabled::evaluation_args(&context),
        serde_json::json!({"chain_id": "stellar:testnet"})
    );
    assert_eq!(
        enabled::evaluation_args(&context)["chain_id"],
        checks::descriptor(&context, CREATE_TOOL).chain_id
    );
}

/// Protected Testnet resolution, preimage check, consumption,
/// derivation and release through the public entries, with the checked
/// chain retained by every value.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn soroban_checked_entries_are_chain_typed() {
    use stellar_agent_soroban_auth::{AuthCredentialsVersion, build_auth_preimage};
    let p = Payment::new("soroban-typed", MainnetConsumer::X402Create).await;
    let auth = p.resolved().await;
    assert_eq!(auth.header.chain, Caip2::Testnet);
    assert_eq!(auth.header.profile, p.context.profile_name());
    assert_eq!(
        format!("{auth:?}").split(' ').next(),
        Some("TestnetSorobanIntentAuthorization")
    );
    let network = testnet_network_id();
    for version in [AuthCredentialsVersion::V1, AuthCredentialsVersion::V2] {
        let preimage = build_auth_preimage(
            version,
            network,
            NONCE,
            EXPIRATION_LEDGER,
            &account(p.agent.public_key()),
            p.root.clone(),
        );
        crate::mainnet::soroban::check_preimage_against_authorization(
            &auth,
            MainnetConsumer::X402Create,
            &preimage,
            &network,
            p.now,
        )
        .unwrap();
    }
    let id = auth.id();
    let receipt = consume_soroban_intent(
        &p.context,
        auth.into_signed(),
        &p.intent_for(&p.root),
        &p.store,
    )
    .unwrap();
    assert_eq!(receipt.header.chain, Caip2::Testnet);
    assert_eq!(p.wire()["authorizations"][0]["state"], "used");
    let entries = vec![p.entry(SorobanCredentials::Address(p.credentials()))];
    let envelope = p.envelope(&entries);
    let child = resolve_soroban_submit(SorobanSubmitRequest {
        context: &p.context,
        receipt,
        final_envelope_xdr: &envelope,
        signed_auth_entries: &entries,
        store: &p.store,
    })
    .unwrap();
    assert_eq!(child.header.chain, Caip2::Testnet);
    assert_eq!(child.payload.intent_record, id);
    consume_soroban_submit(&p.context, child, &envelope, &p.store).unwrap();
    let wire = p.wire();
    assert_eq!(wire["authorizations"][1]["state"], "used");
    assert_eq!(wire["authorizations"][1]["chain"], "stellar:testnet");
    assert_eq!(
        wire["authorizations"][1]["consumption"],
        serde_json::to_value(crate::policy_state::ConsumptionBinding::PayloadRelease {
            intent_record: Some(id),
            final_envelope_sha256: approval_subject_classic(&envelope),
            root_invocation_digest: Some(root_invocation_digest(&p.root).unwrap()),
        })
        .unwrap()
    );
}

/// Both consumers resolve on the actual chain: the signed rule
/// matches only Testnet, the intent digest uses the Testnet network id, an
/// authenticated payment names its used message record as parent, and the
/// native reservation follows the actual network's native asset contract.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn soroban_intent_evaluates_and_mints_on_actual_chain() {
    let cases = [
        ("soroban-mint-create", MainnetConsumer::X402Create, TOKEN),
        (
            "soroban-mint-auth",
            MainnetConsumer::X402Authenticated,
            TOKEN,
        ),
        (
            "soroban-mint-native",
            MainnetConsumer::X402Create,
            native_sac(),
        ),
    ];
    for (label, consumer, contract) in cases {
        let p = Payment::of(label, consumer, contract).await;
        let auth = p.resolved().await;
        let digest = soroban_intent_digest(&testnet_network_id(), &p.root).unwrap();
        assert_eq!(
            auth.payload.binding,
            crate::policy_state::DomainBinding::Soroban {
                intent_digest: digest
            },
            "{label}"
        );
        assert_eq!(auth.header.consumer, consumer, "{label}");
        assert!(!auth.payload.entries.is_empty(), "{label}");
        assert_eq!(
            (auth.payload.nonce, auth.payload.signature_expiration_ledger),
            (NONCE, EXPIRATION_LEDGER)
        );
        let wire = p.wire();
        let records = wire["authorizations"].as_array().unwrap();
        let record = records.last().unwrap();
        assert_eq!(record["state"], "open", "{label}");
        assert_eq!(record["chain"], "stellar:testnet", "{label}");
        match &p.receipt {
            Some(receipt) => assert_eq!(
                record["parent"],
                serde_json::to_value(receipt.id()).unwrap(),
                "{label}"
            ),
            None => assert!(record["parent"].is_null(), "{label}"),
        }
        let reservation = &record["native_reservation"];
        let expected_debit = if contract == native_sac() { "10" } else { "0" };
        assert_eq!(
            reservation["debit_stroops"].to_string().trim_matches('"'),
            expected_debit,
            "{label}: {reservation}"
        );
        assert_eq!(
            p.methods().await,
            ["getNetwork", "getLedgerEntries"],
            "{label}: the endpoint probe and the payer read"
        );
    }
}

/// Every refused intent, plain or authenticated, leaves the store as it was. The consumer, its receipt pairing and the receipt's
/// profile and chain refuse before any request.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn soroban_intent_refuses_before_mint_on_actual_chain() {
    let create = Payment::new("soroban-refuse-create", MainnetConsumer::X402Create).await;
    let SorobanAuthorizedFunction::ContractFn(approved) = &create.root.function else {
        unreachable!()
    };
    let ScVal::Address(destination) = approved.args[1].clone() else {
        unreachable!()
    };
    let payer = account(create.agent.public_key());
    let with_args = |args: Vec<ScVal>| {
        let mut root = create.root.clone();
        let SorobanAuthorizedFunction::ContractFn(function) = &mut root.function else {
            unreachable!()
        };
        function.args = args.try_into().unwrap();
        root
    };
    let mut child = create.root.clone();
    child.sub_invocations = vec![create.root.clone()].try_into().unwrap();
    let mut approve = create.root.clone();
    let SorobanAuthorizedFunction::ContractFn(function) = &mut approve.function else {
        unreachable!()
    };
    function.function_name = "approve".try_into().unwrap();
    let shape_cases: Vec<(&str, SorobanAuthorizedInvocation, P)> = vec![
        ("sub-invocation", child, P::IntentShape),
        ("function", approve, P::IntentShape),
        (
            "contract payer",
            with_args(vec![
                ScVal::Address(ScAddress::Contract(ContractId(Hash([4; 32])))),
                ScVal::Address(destination.clone()),
                ScVal::I128(amount(10)),
            ]),
            P::IntentPayerMismatch,
        ),
        (
            "muxed payer",
            with_args(vec![
                ScVal::Address(ScAddress::MuxedAccount(MuxedEd25519Account {
                    id: 7,
                    ed25519: Uint256(create.agent.public_key()),
                })),
                ScVal::Address(destination.clone()),
                ScVal::I128(amount(10)),
            ]),
            P::IntentPayerMismatch,
        ),
        (
            "other payer",
            with_args(vec![
                ScVal::Address(account([9; 32])),
                ScVal::Address(destination.clone()),
                ScVal::I128(amount(10)),
            ]),
            P::IntentPayerMismatch,
        ),
        (
            "zero amount",
            with_args(vec![
                ScVal::Address(payer.clone()),
                ScVal::Address(destination.clone()),
                ScVal::I128(amount(0)),
            ]),
            P::IntentShape,
        ),
        (
            "negative amount",
            with_args(vec![
                ScVal::Address(payer.clone()),
                ScVal::Address(destination.clone()),
                ScVal::I128(Int128Parts {
                    hi: -1,
                    lo: u64::MAX,
                }),
            ]),
            P::IntentShape,
        ),
        (
            "argument type",
            with_args(vec![
                ScVal::Address(payer.clone()),
                ScVal::Address(destination.clone()),
                ScVal::U64(10),
            ]),
            P::IntentShape,
        ),
        (
            "muxed contract payee before protocol admission",
            with_args(vec![
                ScVal::Address(payer.clone()),
                ScVal::Address(ScAddress::MuxedContract(stellar_xdr::MuxedContract {
                    id: 7,
                    contract_id: ContractId(Hash([6; 32])),
                })),
                ScVal::I128(amount(10)),
            ]),
            P::IntentPayeeProtocolUnsupported,
        ),
    ];
    let before = create.bytes();
    for (case, root, expected) in &shape_cases {
        let intent = create.intent_for(root);
        let authority = create.authority();
        assert_eq!(
            refused(resolve_soroban_intent(create.request(&intent, &authority)).await),
            *expected,
            "{case}"
        );
        assert_eq!(create.bytes(), before, "{case}");
    }
    // A Mainnet network id refuses on protected Testnet.
    let mut intent = create.intent_for(&create.root);
    intent.network_id = super::super::soroban::chain_network_id(Caip2::Mainnet);
    let authority = create.authority();
    assert_eq!(
        refused(resolve_soroban_intent(create.request(&intent, &authority)).await),
        P::IntentNetworkMismatch
    );
    // The approval binds the plain subject: another root's digest differs.
    let other = transfer(TOKEN, payer.clone(), destination.clone(), amount(11));
    let intent = create.intent_for(&other);
    assert_eq!(
        refused(resolve_soroban_intent(create.request(&intent, &authority)).await),
        P::ApprovalSubjectMismatch
    );
    assert_eq!(create.bytes(), before);
    let probes = create.methods().await.len();

    // Consumer and receipt pairing precede every request.
    let mut intent = create.intent_for(&create.root);
    intent.consumer = MainnetConsumer::CliPay;
    assert_eq!(
        refused(resolve_soroban_intent(create.request(&intent, &authority)).await),
        P::ConsumerMismatch
    );
    let mut intent = create.intent_for(&create.root);
    intent.consumer = MainnetConsumer::X402Authenticated;
    assert_eq!(
        refused(resolve_soroban_intent(create.request(&intent, &authority)).await),
        P::IntentRecordMismatch,
        "an authenticated request without its message receipt"
    );
    assert_eq!(create.methods().await.len(), probes);
    assert_eq!(create.bytes(), before);
    // An unreachable endpoint refuses before the account read.
    let unreachable = checked(&create.f)
        .with_test_transport_routes(&[("rpc.example.invalid", "http://127.0.0.1:9")]);
    let unreachable_client = unreachable.primary_client().unwrap();
    let intent = create.intent_for(&create.root);
    let mut request = create.request(&intent, &authority);
    request.context = &unreachable;
    request.client = &unreachable_client;
    assert_eq!(
        refused(resolve_soroban_intent(request).await),
        P::EndpointUnavailable
    );
    assert_eq!(create.bytes(), before);
    drop(authority);
    // Each fixture installs its own keyring: one at a time.
    drop(create);

    let auth = Payment::new("soroban-refuse-auth", MainnetConsumer::X402Authenticated).await;
    let auth_before = auth.bytes();
    let auth_probes = auth.methods().await.len();
    let auth_authority = auth.authority();
    let mut intent = auth.intent_for(&auth.root);
    intent.consumer = MainnetConsumer::X402Create;
    assert_eq!(
        refused(resolve_soroban_intent(auth.request(&intent, &auth_authority)).await),
        P::ConsumerMismatch,
        "a plain request with a message receipt is never routed as authenticated"
    );
    // An authenticated request whose receipt names another profile or chain
    // refuses before the endpoint probe, the account read and the store.
    for (case, expected) in [("profile", P::ProfileMismatch), ("chain", P::ChainMismatch)] {
        let receipt = auth.faulted_receipt(|header, _| match case {
            "profile" => header.profile = "foreign".to_owned(),
            _ => header.chain = Caip2::Mainnet,
        });
        let intent = auth.intent_for(&auth.root);
        let mut request = auth.request(&intent, &auth_authority);
        request.authenticated = Some(&receipt);
        assert_eq!(
            refused(resolve_soroban_intent(request).await),
            expected,
            "{case}"
        );
        assert_eq!(auth.methods().await.len(), auth_probes, "{case}");
        assert_eq!(auth.bytes(), auth_before, "{case}");
    }
    // Another home domain is another approval subject.
    let receipt = auth.faulted_receipt(|_, facts| {
        facts.domain.home_domain = "other.example.com".to_owned();
    });
    let intent = auth.intent_for(&auth.root);
    let mut request = auth.request(&intent, &auth_authority);
    request.authenticated = Some(&receipt);
    assert_eq!(
        refused(resolve_soroban_intent(request).await),
        P::ApprovalSubjectMismatch
    );
    assert_eq!(auth.bytes(), auth_before);
}

/// A consumption fault: the change to the signed intent, the proposed intent
/// or the store, and whether the audit anchor lags.
type ConsumeFault = fn(&mut Authorization<Testnet, SignedSorobanIntent>, &mut SorobanIntent<'_>);

/// Consumption keeps the entry and use identity,
/// checks profile, chain, store, network, consumer and digest in that order
/// before the audit facts and the store transition, and returns no receipt on
/// a refusal.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn soroban_consumption_retains_entry_and_use_identity() {
    for consumer in [
        MainnetConsumer::X402Create,
        MainnetConsumer::X402Authenticated,
    ] {
        let p = Payment::new(&format!("soroban-use-{consumer:?}"), consumer).await;
        let auth = p.resolved().await;
        let (id, facts, ttl, signer) = (
            auth.id(),
            auth.payload.facts,
            auth.payload.authorization_ttl_ms,
            auth.signer_public_key(),
        );
        let lease = std::sync::Arc::downgrade(auth.header.audit.writer());
        let leases = lease.strong_count();
        let intent = p.intent_for(&p.root);
        let receipt =
            consume_soroban_intent(&p.context, auth.into_signed(), &intent, &p.store).unwrap();
        assert_eq!(receipt.header.id, id);
        assert_eq!(receipt.header.chain, Caip2::Testnet);
        assert_eq!(receipt.header.profile, p.context.profile_name());
        assert_eq!(receipt.header.consumer, consumer);
        assert_eq!(receipt.header.signer.public_key, signer);
        assert_eq!(signer, p.agent.public_key());
        assert_eq!(
            (receipt.nonce, receipt.signature_expiration_ledger),
            (NONCE, EXPIRATION_LEDGER)
        );
        let digest = soroban_intent_digest(&intent.network_id, &p.root).unwrap();
        assert_eq!(receipt.intent, digest);
        assert_eq!(receipt.root, root_invocation_digest(&p.root).unwrap());
        assert_eq!(receipt.facts, facts);
        assert_eq!(receipt.authorization_ttl_ms, ttl);
        assert_eq!(lease.strong_count(), leases, "the lease moves once");
        let wire = p.wire();
        let record = wire["authorizations"]
            .as_array()
            .unwrap()
            .last()
            .unwrap()
            .clone();
        assert_eq!(record["state"], "used");
        assert_eq!(
            record["consumption"],
            serde_json::to_value(crate::policy_state::ConsumptionBinding::RetainedIntent {
                intent_digest: digest
            })
            .unwrap()
        );
        drop(receipt);
        assert_eq!(lease.strong_count(), leases - 1);
    }

    let cases: [(&str, ConsumeFault, bool, bool, P); 15] = [
        (
            "profile",
            |a, _| a.header.profile = "foreign".into(),
            false,
            false,
            P::ProfileMismatch,
        ),
        (
            "chain",
            |a, _| a.header.chain = Caip2::Mainnet,
            false,
            false,
            P::ChainMismatch,
        ),
        ("store", |_, _| {}, true, false, P::StoreMismatch),
        (
            "network",
            |_, i| i.network_id = super::super::soroban::chain_network_id(Caip2::Mainnet),
            false,
            false,
            P::IntentNetworkMismatch,
        ),
        (
            "consumer",
            |_, i| i.consumer = MainnetConsumer::X402Authenticated,
            false,
            false,
            P::ConsumerMismatch,
        ),
        (
            "unsupported consumer",
            |a, i| {
                a.header.consumer = MainnetConsumer::CliPay;
                i.consumer = MainnetConsumer::CliPay;
            },
            false,
            false,
            P::ConsumerMismatch,
        ),
        (
            "binding",
            |a, _| {
                a.payload.binding = crate::policy_state::DomainBinding::X402Submit {
                    final_envelope_sha256: [0; 32],
                    root_invocation_digest: [0; 32],
                };
            },
            false,
            false,
            P::BindingMismatch,
        ),
        (
            "digest",
            |_, i| i.root_invocation = changed_root(),
            false,
            false,
            P::IntentDigest,
        ),
        ("audit", |_, _| {}, false, true, P::AuditNotAnchored),
        (
            "network before consumer",
            |_, i| {
                i.network_id = [8; 32];
                i.consumer = MainnetConsumer::X402Authenticated;
            },
            false,
            false,
            P::IntentNetworkMismatch,
        ),
        (
            "consumer before digest",
            |_, i| {
                i.consumer = MainnetConsumer::X402Authenticated;
                i.root_invocation = changed_root();
            },
            false,
            false,
            P::ConsumerMismatch,
        ),
        (
            "profile before audit",
            |a, _| a.header.profile = "foreign".into(),
            false,
            true,
            P::ProfileMismatch,
        ),
        (
            "chain before audit",
            |a, _| a.header.chain = Caip2::Mainnet,
            false,
            true,
            P::ChainMismatch,
        ),
        (
            "store before audit",
            |_, _| {},
            true,
            true,
            P::StoreMismatch,
        ),
        (
            "chain before network",
            |a, i| {
                a.header.chain = Caip2::Mainnet;
                i.network_id = [8; 32];
            },
            false,
            false,
            P::ChainMismatch,
        ),
    ];
    for (case, fault, other_store, lag, expected) in cases {
        let p = Payment::new(
            &format!("soroban-use-{}", case.replace(' ', "-")),
            MainnetConsumer::X402Create,
        )
        .await;
        let mut signed = p.resolved().await.into_signed();
        let mut intent = p.intent_for(&p.root);
        fault(&mut signed, &mut intent);
        if lag {
            p.lag_audit_anchor();
        }
        let other = p.other_store();
        let store = if other_store { &other } else { &p.store };
        let before = p.bytes();
        assert_eq!(
            refused(consume_soroban_intent(&p.context, signed, &intent, store)),
            expected,
            "{case}"
        );
        assert_eq!(p.bytes(), before, "{case}: the record stays open");
        assert!(
            !other.path().exists(),
            "{case}: the other store is untouched"
        );
    }
}

/// A root invocation the approval never covered.
fn changed_root() -> &'static SorobanAuthorizedInvocation {
    static ROOT: std::sync::OnceLock<SorobanAuthorizedInvocation> = std::sync::OnceLock::new();
    ROOT.get_or_init(|| transfer(TOKEN, account([1; 32]), account([2; 32]), amount(12)))
}

/// The final envelope of a submission case.
enum Envelope {
    /// The approved transfer carrying the case's envelope entries.
    Derived,
    /// The approved contract's other function carrying those entries.
    Calling(&'static str),
    /// This text in place of an envelope.
    Text(&'static str),
}

/// A submission fault: the envelope entries and the expected entries, the
/// final envelope, and the change to the receipt.
struct SubmitCase {
    name: &'static str,
    entries: fn(
        &Payment,
    ) -> (
        Vec<SorobanAuthorizationEntry>,
        Vec<SorobanAuthorizationEntry>,
    ),
    envelope: Envelope,
    receipt: fn(&mut IntentUseReceipt<Testnet>),
    other_store: bool,
    expected: P,
}

fn same(
    entries: Vec<SorobanAuthorizationEntry>,
) -> (
    Vec<SorobanAuthorizationEntry>,
    Vec<SorobanAuthorizationEntry>,
) {
    (entries.clone(), entries)
}

fn with_credentials(
    p: &Payment,
    edit: fn(&mut SorobanAddressCredentials),
) -> Vec<SorobanAuthorizationEntry> {
    let mut credentials = p.credentials();
    edit(&mut credentials);
    vec![p.entry(SorobanCredentials::Address(credentials))]
}

fn signed(p: &Payment) -> Vec<SorobanAuthorizationEntry> {
    vec![p.entry(SorobanCredentials::Address(p.credentials()))]
}

fn unrelated(p: &Payment) -> SorobanAuthorizationEntry {
    SorobanAuthorizationEntry {
        credentials: SorobanCredentials::Address(p.credentials()),
        root_invocation: changed_root().clone(),
    }
}

/// The derivation checks the receipt's identity and store first,
/// then the envelope, the exact entry vector, exactly one entry, its root,
/// and the final credentials' kind, address, nonce and signature expiration
/// ledger before the child mint.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn soroban_submit_rejects_substituted_entry_facts() {
    // Address and AddressV2 credentials of the enrolled account derive the
    // one child of the used intent, for both consumers.
    for (consumer, v2) in [
        (MainnetConsumer::X402Create, false),
        (MainnetConsumer::X402Create, true),
        (MainnetConsumer::X402Authenticated, false),
    ] {
        let p = Payment::new(&format!("soroban-derive-{consumer:?}-{v2}"), consumer).await;
        let receipt = p.consumed().await;
        let parent = receipt.header.id;
        let entries = vec![p.entry(if v2 {
            SorobanCredentials::AddressV2(p.credentials())
        } else {
            SorobanCredentials::Address(p.credentials())
        })];
        let envelope = p.envelope(&entries);
        let spend = p.wire()["entries"].clone();
        let child = resolve_soroban_submit(SorobanSubmitRequest {
            context: &p.context,
            receipt,
            final_envelope_xdr: &envelope,
            signed_auth_entries: &entries,
            store: &p.store,
        })
        .unwrap();
        assert_eq!(child.payload.intent_record, parent);
        let wire = p.wire();
        let record = wire["authorizations"]
            .as_array()
            .unwrap()
            .last()
            .unwrap()
            .clone();
        assert_eq!(record["parent"], serde_json::to_value(parent).unwrap());
        assert_eq!(record["state"], "open");
        assert_eq!(wire["entries"], spend, "the child adds no debit");
    }

    let cases = [
        SubmitCase {
            name: "foreign account",
            entries: |p| same(with_credentials(p, |c| c.address = account([9; 32]))),
            envelope: Envelope::Derived,
            receipt: |_| {},
            other_store: false,
            expected: P::PreimageAddress,
        },
        SubmitCase {
            name: "contract address",
            entries: |p| {
                same(with_credentials(p, |c| {
                    c.address = ScAddress::Contract(ContractId(Hash([5; 32])))
                }))
            },
            envelope: Envelope::Derived,
            receipt: |_| {},
            other_store: false,
            expected: P::PreimageAddress,
        },
        SubmitCase {
            name: "muxed address",
            entries: |p| {
                let key = p.agent.public_key();
                let mut credentials = p.credentials();
                credentials.address = ScAddress::MuxedAccount(MuxedEd25519Account {
                    id: 7,
                    ed25519: Uint256(key),
                });
                same(vec![p.entry(SorobanCredentials::Address(credentials))])
            },
            envelope: Envelope::Derived,
            receipt: |_| {},
            other_store: false,
            expected: P::PreimageAddress,
        },
        SubmitCase {
            name: "nonce",
            entries: |p| same(with_credentials(p, |c| c.nonce = NONCE + 1)),
            envelope: Envelope::Derived,
            receipt: |_| {},
            other_store: false,
            expected: P::EntryNonce,
        },
        SubmitCase {
            name: "negative nonce",
            entries: |p| same(with_credentials(p, |c| c.nonce = -NONCE)),
            envelope: Envelope::Derived,
            receipt: |_| {},
            other_store: false,
            expected: P::EntryNonce,
        },
        SubmitCase {
            name: "shorter expiration",
            entries: |p| {
                same(with_credentials(p, |c| {
                    c.signature_expiration_ledger = EXPIRATION_LEDGER - 1
                }))
            },
            envelope: Envelope::Derived,
            receipt: |_| {},
            other_store: false,
            expected: P::EntryExpiration,
        },
        SubmitCase {
            name: "longer expiration",
            entries: |p| {
                same(with_credentials(p, |c| {
                    c.signature_expiration_ledger = EXPIRATION_LEDGER + 1
                }))
            },
            envelope: Envelope::Derived,
            receipt: |_| {},
            other_store: false,
            expected: P::EntryExpiration,
        },
        SubmitCase {
            name: "source account",
            entries: |p| same(vec![p.entry(SorobanCredentials::SourceAccount)]),
            envelope: Envelope::Derived,
            receipt: |_| {},
            other_store: false,
            expected: P::AuthEntriesMismatch,
        },
        SubmitCase {
            name: "delegates",
            entries: |p| {
                same(vec![p.entry(SorobanCredentials::AddressWithDelegates(
                    stellar_xdr::SorobanAddressCredentialsWithDelegates {
                        address_credentials: p.credentials(),
                        delegates: vec![].try_into().unwrap(),
                    },
                ))])
            },
            envelope: Envelope::Derived,
            receipt: |_| {},
            other_store: false,
            expected: P::AuthEntriesMismatch,
        },
        SubmitCase {
            name: "extra unrelated entry",
            entries: |p| same([signed(p), vec![unrelated(p)]].concat()),
            envelope: Envelope::Derived,
            receipt: |_| {},
            other_store: false,
            expected: P::DerivationMismatch,
        },
        SubmitCase {
            name: "two matching entries",
            entries: |p| same([signed(p), signed(p)].concat()),
            envelope: Envelope::Derived,
            receipt: |_| {},
            other_store: false,
            expected: P::DerivationMismatch,
        },
        SubmitCase {
            name: "no entries",
            entries: |_| same(vec![]),
            envelope: Envelope::Derived,
            receipt: |_| {},
            other_store: false,
            expected: P::DerivationMismatch,
        },
        SubmitCase {
            name: "unrelated root only",
            entries: |p| same(vec![unrelated(p)]),
            envelope: Envelope::Derived,
            receipt: |_| {},
            other_store: false,
            expected: P::DerivationMismatch,
        },
        SubmitCase {
            name: "unequal vectors before count",
            entries: |p| ([signed(p), vec![unrelated(p)]].concat(), signed(p)),
            envelope: Envelope::Derived,
            receipt: |_| {},
            other_store: false,
            expected: P::AuthEntriesMismatch,
        },
        SubmitCase {
            name: "reordered vectors",
            entries: |p| {
                (
                    [vec![unrelated(p)], signed(p)].concat(),
                    [signed(p), vec![unrelated(p)]].concat(),
                )
            },
            envelope: Envelope::Derived,
            receipt: |_| {},
            other_store: false,
            expected: P::AuthEntriesMismatch,
        },
        SubmitCase {
            name: "malformed envelope",
            entries: |p| same(signed(p)),
            envelope: Envelope::Text("malformed"),
            receipt: |_| {},
            other_store: false,
            expected: P::DerivationMismatch,
        },
        SubmitCase {
            name: "changed root digest",
            entries: |p| same(signed(p)),
            envelope: Envelope::Derived,
            receipt: |r| r.root = [0x77; 32],
            other_store: false,
            expected: P::DerivationMismatch,
        },
        SubmitCase {
            name: "changed intent digest",
            entries: |p| same(signed(p)),
            envelope: Envelope::Derived,
            receipt: |r| r.intent = [0x66; 32],
            other_store: false,
            expected: P::DerivationMismatch,
        },
        SubmitCase {
            name: "other function",
            entries: |p| same(signed(p)),
            envelope: Envelope::Calling("approve"),
            receipt: |_| {},
            other_store: false,
            expected: P::DerivationMismatch,
        },
        SubmitCase {
            name: "profile before envelope",
            entries: |p| same(signed(p)),
            envelope: Envelope::Text("malformed"),
            receipt: |r| r.header.profile = "foreign".into(),
            other_store: false,
            expected: P::ProfileMismatch,
        },
        SubmitCase {
            name: "profile before credentials",
            entries: |p| same(vec![p.entry(SorobanCredentials::SourceAccount)]),
            envelope: Envelope::Derived,
            receipt: |r| r.header.profile = "foreign".into(),
            other_store: false,
            expected: P::ProfileMismatch,
        },
        SubmitCase {
            name: "chain before envelope",
            entries: |p| same(signed(p)),
            envelope: Envelope::Text("malformed"),
            receipt: |r| r.header.chain = Caip2::Mainnet,
            other_store: false,
            expected: P::ChainMismatch,
        },
        SubmitCase {
            name: "chain before count",
            entries: |_| same(vec![]),
            envelope: Envelope::Derived,
            receipt: |r| r.header.chain = Caip2::Mainnet,
            other_store: false,
            expected: P::ChainMismatch,
        },
        SubmitCase {
            name: "store",
            entries: |p| same(signed(p)),
            envelope: Envelope::Derived,
            receipt: |_| {},
            other_store: true,
            expected: P::StoreMismatch,
        },
        SubmitCase {
            name: "store before envelope",
            entries: |p| same(signed(p)),
            envelope: Envelope::Text("malformed"),
            receipt: |_| {},
            other_store: true,
            expected: P::StoreMismatch,
        },
    ];
    for case in cases {
        let p = Payment::new(
            &format!("soroban-submit-{}", case.name.replace(' ', "-")),
            MainnetConsumer::X402Create,
        )
        .await;
        let mut receipt = p.consumed().await;
        (case.receipt)(&mut receipt);
        let (in_envelope, expected_entries) = (case.entries)(&p);
        let envelope = match case.envelope {
            Envelope::Derived => p.envelope(&in_envelope),
            Envelope::Calling(function) => p.envelope_calling(&in_envelope, Some(function)),
            Envelope::Text(text) => text.to_owned(),
        };
        let other = p.other_store();
        let before = p.bytes();
        assert_eq!(
            refused(resolve_soroban_submit(SorobanSubmitRequest {
                context: &p.context,
                receipt,
                final_envelope_xdr: &envelope,
                signed_auth_entries: &expected_entries,
                store: if case.other_store { &other } else { &p.store },
            })),
            case.expected,
            "{}",
            case.name
        );
        assert_eq!(p.bytes(), before, "{}: no child is minted", case.name);
        assert!(
            !other.path().exists(),
            "{}: the other store is untouched",
            case.name
        );
    }
}

/// A release fault: the change to the child and whether the envelope text
/// differs, the store is another one, or the audit anchor lags.
type ReleaseFault = fn(&mut Authorization<Testnet, X402Submit>);

/// The release consumes the child once in its own store after the
/// profile, chain, store, binding and envelope checks and the audit facts;
/// the used intent keeps its spend, and no refusal releases or frees it.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn soroban_continuation_consumes_once_without_cross_chain_release() {
    for consumer in [
        MainnetConsumer::X402Create,
        MainnetConsumer::X402Authenticated,
    ] {
        let p = Payment::new(&format!("soroban-release-{consumer:?}"), consumer).await;
        let receipt = p.consumed().await;
        let parent = receipt.header.id;
        let spend = p.wire()["entries"].clone();
        let entries = signed(&p);
        let envelope = p.envelope(&entries);
        let child = resolve_soroban_submit(SorobanSubmitRequest {
            context: &p.context,
            receipt,
            final_envelope_xdr: &envelope,
            signed_auth_entries: &entries,
            store: &p.store,
        })
        .unwrap();
        let (digest, root) = child
            .final_envelope(&approval_subject_classic(&envelope))
            .unwrap();
        assert_eq!(digest, approval_subject_classic(&envelope));
        assert_eq!(root, root_invocation_digest(&p.root).unwrap());
        assert_eq!(child.check_final_envelope(&digest), Ok(()));
        let id = child.id();
        consume_soroban_submit(&p.context, child, &envelope, &p.store).unwrap();
        // After reopening, neither the intent nor its release is open again.
        let reopened = PersistedWindowStore::at_path(p.store.path().to_path_buf());
        assert!(
            reopened
                .open_authorizations(p.context.profile(), p.now)
                .unwrap()
                .is_empty()
        );
        let wire = p.wire();
        let records = wire["authorizations"].as_array().unwrap();
        let release = records
            .iter()
            .find(|record| record["id"] == serde_json::to_value(id).unwrap())
            .unwrap();
        let intent = records
            .iter()
            .find(|record| record["id"] == serde_json::to_value(parent).unwrap())
            .unwrap();
        assert_eq!(release["state"], "used");
        assert_eq!(intent["state"], "used");
        assert_eq!(
            release["consumption"],
            serde_json::to_value(crate::policy_state::ConsumptionBinding::PayloadRelease {
                intent_record: Some(parent),
                final_envelope_sha256: digest,
                root_invocation_digest: Some(root),
            })
            .unwrap()
        );
        assert_eq!(
            wire["entries"], spend,
            "the release frees no spend and adds none"
        );
    }

    let cases: [(&str, ReleaseFault, bool, bool, bool, P); 11] = [
        ("envelope", |_| {}, true, false, false, P::FinalEnvelope),
        (
            "binding",
            |c| {
                c.payload.binding = crate::policy_state::DomainBinding::Soroban {
                    intent_digest: [0; 32],
                };
            },
            false,
            false,
            false,
            P::BindingMismatch,
        ),
        (
            "profile",
            |c| c.header.profile = "foreign".into(),
            false,
            false,
            false,
            P::ProfileMismatch,
        ),
        (
            "chain",
            |c| c.header.chain = Caip2::Mainnet,
            false,
            false,
            false,
            P::ChainMismatch,
        ),
        ("store", |_| {}, false, true, false, P::StoreMismatch),
        ("audit", |_| {}, false, false, true, P::AuditNotAnchored),
        (
            "profile before envelope",
            |c| c.header.profile = "foreign".into(),
            true,
            false,
            false,
            P::ProfileMismatch,
        ),
        (
            "profile before audit",
            |c| c.header.profile = "foreign".into(),
            false,
            false,
            true,
            P::ProfileMismatch,
        ),
        (
            "chain before envelope",
            |c| c.header.chain = Caip2::Mainnet,
            true,
            false,
            false,
            P::ChainMismatch,
        ),
        (
            "chain before audit",
            |c| c.header.chain = Caip2::Mainnet,
            false,
            false,
            true,
            P::ChainMismatch,
        ),
        (
            "envelope before audit",
            |_| {},
            true,
            false,
            true,
            P::FinalEnvelope,
        ),
    ];
    for (case, fault, other_text, other_store, lag, expected) in cases {
        let p = Payment::new(
            &format!("soroban-release-{}", case.replace(' ', "-")),
            MainnetConsumer::X402Create,
        )
        .await;
        let receipt = p.consumed().await;
        let entries = signed(&p);
        let envelope = p.envelope(&entries);
        let mut child = resolve_soroban_submit(SorobanSubmitRequest {
            context: &p.context,
            receipt,
            final_envelope_xdr: &envelope,
            signed_auth_entries: &entries,
            store: &p.store,
        })
        .unwrap();
        fault(&mut child);
        if lag {
            p.lag_audit_anchor();
        }
        let other = p.other_store();
        let before = p.bytes();
        assert_eq!(
            refused(consume_soroban_submit(
                &p.context,
                child,
                if other_text {
                    "another payload"
                } else {
                    &envelope
                },
                if other_store { &other } else { &p.store },
            )),
            expected,
            "{case}"
        );
        assert_eq!(
            p.bytes(),
            before,
            "{case}: the child stays open and the intent keeps its spend"
        );
        assert!(
            !other.path().exists(),
            "{case}: the other store is untouched"
        );
    }
}

/// The shared library does not widen the public build barriers: a
/// Mainnet profile never yields a checked Testnet context, and without
/// mainnet writes it yields no Mainnet context either.
#[test]
#[serial_test::serial]
fn soroban_migration_keeps_public_and_backend_barriers() {
    use stellar_agent_core::profile::name::ResolvedProfileName;
    let f = MainnetConsentFixture::new("soroban-barrier");
    assert!(f.profile().chain_id.is_mainnet());
    let profiles = f.home().join("profiles");
    let name = ResolvedProfileName::from_flag(f.name());
    let testnet = crate::NetworkContext::testnet_write(
        f.profile(),
        &name,
        &profiles,
        crate::MainnetEndpointFlags::default(),
    );
    assert_eq!(
        testnet.err().map(|error| error.code()),
        Some("network.mainnet_write_forbidden")
    );
    let mainnet = crate::NetworkContext::mainnet_write(
        f.profile(),
        &name,
        &profiles,
        crate::MainnetEndpointFlags::default(),
    );
    // The network crate forwards its feature to this core flag.
    if stellar_agent_core::build_info::MAINNET_WRITE {
        assert_eq!(mainnet.unwrap().chain(), Caip2::Mainnet);
    } else {
        assert_eq!(
            mainnet.err().map(|error| error.code()),
            Some("network.mainnet_write_forbidden")
        );
    }
}
