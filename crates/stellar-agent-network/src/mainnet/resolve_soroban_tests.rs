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
    CONSUMER_EPHEMERAL, CONSUMER_HOME_DOMAIN, CONSUMER_SIGNER_SEED, Rows, audit, checked,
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
/// The contract a contract payee names.
const PAYEE_CONTRACT: [u8; 32] = [6; 32];
/// The mux ID of a muxed contract payee.
const PAYEE_MUX_ID: u64 = 7;
/// The native balance the local endpoint reports for the payer, the test
/// support envelope's default account balance.
const PAYER_BALANCE_STROOPS: i64 = 100_000_000_000;
/// How long before the payment's instant a floor fixture commits the
/// store's first write: the 300 s establishment allowance of the native
/// coverage marker that write sets, plus 5 s, so that the endpoint's close
/// time of now lies past the marker's admissible close time.
const COVERAGE_LEAD_MS: u64 = 305_000;
const CREATE_TOOL: &str = "stellar_x402_create_payment";
const AUTHENTICATED_TOOL: &str = "stellar_x402_authenticated_payment";

/// The authority a payment proceeds under.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::mainnet) enum Authority {
    /// The operator's retained approval, under a rule that requires one.
    Approval,
    /// The signed policy's own decision, under a rule that allows.
    Policy,
}

/// The payee of a payment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Payee {
    /// The envelope's destination account.
    Account,
    /// [`PAYEE_CONTRACT`].
    Contract,
    /// [`PAYEE_CONTRACT`] with [`PAYEE_MUX_ID`], which the endpoint admits
    /// at protocol 30.
    MuxedContract,
}

/// How a payment fixture differs from a token payment to the envelope's
/// destination account under the operator's approval, without a floor.
#[derive(Clone, Copy, Debug)]
pub(in crate::mainnet) struct Setup {
    consumer: MainnetConsumer,
    contract: [u8; 32],
    payee: Payee,
    pub(in crate::mainnet) authority: Authority,
    /// The `balance_floor` of the payment rule, in stroops.
    floor: Option<i64>,
}

impl Setup {
    pub(in crate::mainnet) fn of(consumer: MainnetConsumer) -> Self {
        Self {
            consumer,
            contract: TOKEN,
            payee: Payee::Account,
            authority: Authority::Approval,
            floor: None,
        }
    }
}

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

/// A funded account observed at its instant, with no reservations, so the
/// operator's decision under a floor rule decides as funded.
struct Funded(u64);

impl stellar_agent_core::policy::v1::AccountReservesView for Funded {
    fn reserves_stroops(&self, _: i64) -> i64 {
        10_000_000
    }

    fn balance_stroops(
        &self,
    ) -> Result<i64, stellar_agent_core::policy::v1::AccountReserveLookupError> {
        Ok(i64::MAX)
    }

    fn observation(&self) -> Option<stellar_agent_core::policy::v1::AccountObservation> {
        Some(stellar_agent_core::policy::v1::AccountObservation {
            ledger_sequence: 100,
            observed_at_ms: self.0,
            close_time_floor_ms: self.0,
        })
    }

    fn effective_native_reservations_stroops(&self) -> Option<u64> {
        Some(0)
    }
}

/// Answers the endpoint probe at protocol 30, which admits muxed contract
/// payees.
async fn mount_protocol_30(server: &wiremock::MockServer) {
    let mut network = stellar_agent_test_support::signed_envelope::get_network_result(
        Caip2::Testnet.network_passphrase(),
    );
    network["protocolVersion"] = 30.into();
    wiremock::Mock::given(wiremock::matchers::body_partial_json(
        serde_json::json!({"method": "getNetwork"}),
    ))
    .respond_with(stellar_agent_test_support::EchoIdResponder::new(network))
    .with_priority(1)
    .mount(server)
    .await;
}

/// Answers the floor read's readiness check: healthy, at the ledger of the
/// payer answer, closed now.
async fn mount_readiness(server: &wiremock::MockServer) {
    use wiremock::matchers::{body_partial_json, method};
    let close = stellar_agent_core::timefmt::now_unix_ms().unwrap() / 1_000;
    for (rpc, result) in [
        (
            "getHealth",
            serde_json::json!({
                "status": "healthy", "latestLedger": 100, "oldestLedger": 1,
                "ledgerRetentionWindow": 99, "oldestLedgerCloseTime": 1,
                "latestLedgerCloseTime": close
            }),
        ),
        (
            "getLedgers",
            serde_json::json!({
                "latestLedger": 100, "oldestLedger": 1,
                "latestLedgerCloseTime": close.to_string(),
                "oldestLedgerCloseTime": 1, "cursor": "100", "ledgers": []
            }),
        ),
    ] {
        wiremock::Mock::given(method("POST"))
            .and(body_partial_json(serde_json::json!({"method": rpc})))
            .respond_with(stellar_agent_test_support::EchoIdResponder::new(result))
            .mount(server)
            .await;
    }
}

/// A protected Testnet x402 payment of 10 units: a signed policy whose rule
/// matches only `stellar:testnet` for the consumer's tool, the enablement,
/// a local endpoint that serves the network and the payer account, the
/// enrolled agent, a store with the retained consent of the operator's
/// approval and, for an authenticated payment, the used message record the
/// payment continues. Under a floor the endpoint also serves readiness and
/// the store's first write precedes the payment by [`COVERAGE_LEAD_MS`].
pub(in crate::mainnet) struct Payment {
    pub(in crate::mainnet) f: MainnetConsentFixture,
    pub(in crate::mainnet) source: SignedTestEnvelope,
    pub(in crate::mainnet) server: wiremock::MockServer,
    pub(in crate::mainnet) context: CheckedWriteContext<Testnet>,
    pub(in crate::mainnet) client: StellarRpcClient,
    pub(in crate::mainnet) policy: VerifiedPolicy,
    pub(in crate::mainnet) enablement: EnablementRecord,
    pub(in crate::mainnet) agent: EnrolledSigner,
    pub(in crate::mainnet) store: PersistedWindowStore,
    pub(in crate::mainnet) root: SorobanAuthorizedInvocation,
    pub(in crate::mainnet) consumer: MainnetConsumer,
    pub(in crate::mainnet) proof: ApprovalWitness,
    pub(in crate::mainnet) decision: MainnetDecision,
    pub(in crate::mainnet) link: OperationLink,
    pub(in crate::mainnet) receipt: Option<MessageUseReceipt<Testnet>>,
    pub(in crate::mainnet) setup: Setup,
    pub(in crate::mainnet) clock: crate::clock::TestClockGuard,
    pub(in crate::mainnet) now: u64,
}

impl Payment {
    pub(in crate::mainnet) async fn new(label: &str, consumer: MainnetConsumer) -> Self {
        Self::of(label, consumer, TOKEN).await
    }

    async fn of(label: &str, consumer: MainnetConsumer, contract: [u8; 32]) -> Self {
        Self::with(
            label,
            Setup {
                contract,
                ..Setup::of(consumer)
            },
        )
        .await
    }

    pub(in crate::mainnet) async fn unconsumed(label: &str, authority: Authority) -> Self {
        let setup = Setup {
            authority,
            ..Setup::of(MainnetConsumer::X402Authenticated)
        };
        Self::build(label, setup, false).await
    }

    async fn with(label: &str, setup: Setup) -> Self {
        Self::build(label, setup, true).await
    }

    async fn build(label: &str, setup: Setup, consume_message: bool) -> Self {
        Self::build_rules(label, setup, consume_message, None).await
    }

    pub(in crate::mainnet) async fn denying_authenticated(label: &str) -> Self {
        Self::build_rules(
            label,
            Setup::of(MainnetConsumer::X402Authenticated),
            true,
            Some(5),
        )
        .await
    }

    pub(in crate::mainnet) async fn matching_payment_tools(label: &str) -> Self {
        Self::build_rules(
            label,
            Setup::of(MainnetConsumer::X402Authenticated),
            true,
            Some(100),
        )
        .await
    }

    async fn build_rules(
        label: &str,
        setup: Setup,
        consume_message: bool,
        both_tools: Option<u64>,
    ) -> Self {
        let Setup {
            consumer, contract, ..
        } = setup;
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
        let payee = match setup.payee {
            Payee::Account => account(
                stellar_strkey::ed25519::PublicKey::from_string(source.destination())
                    .unwrap()
                    .0,
            ),
            Payee::Contract => ScAddress::Contract(ContractId(Hash(PAYEE_CONTRACT))),
            Payee::MuxedContract => ScAddress::MuxedContract(stellar_xdr::MuxedContract {
                id: PAYEE_MUX_ID,
                contract_id: ContractId(Hash(PAYEE_CONTRACT)),
            }),
        };
        let destination =
            stellar_agent_core::sc_address::scaddress_destination_strkey(&payee).unwrap();
        let mut raw = f
            .policy_body(2, &[&fixture_authenticator()])
            .replace(ALLOWED_DESTINATION, source.destination())
            .replace("stellar_pay", tool);
        if setup.payee != Payee::Account {
            // The rule lists the contract payee, mux ID included, instead.
            let listed = format!(
                "kinds = [\"G_ACCOUNT\"], allowlist = [\"{}\"]",
                source.destination()
            );
            assert!(raw.contains(&listed));
            raw = raw.replace(
                &listed,
                &format!("kinds = [\"C_ACCOUNT\"], allowlist = [\"{destination}\"]"),
            );
        }
        if contract != native_sac() {
            let token = stellar_strkey::Contract(contract).to_string().to_string();
            raw = raw.replace("\"native\"", &format!("\"{token}\"")).replace(
                "native = \"10000000000\"",
                &format!("\"{token}\" = \"10000000000\""),
            );
        }
        if setup.authority == Authority::Policy {
            let approving =
                "decision = \"require_approval\"\nallow_opaque_signing = false\nttl_secs = 3600";
            assert!(raw.contains(approving));
            raw = raw.replacen(
                approving,
                "decision = \"allow\"\nallow_opaque_signing = false",
                1,
            );
        }
        if let Some(min) = setup.floor {
            // The payment rule is the first rule and lists one criterion a line.
            assert!(raw.contains(&format!(
                "tool = \"{tool}\", chain = \"stellar:testnet\" }}\ncriteria = [\n"
            )));
            raw = raw.replacen(
                "criteria = [\n",
                &format!(
                    "criteria = [\n    {{ kind = \"balance_floor\", min_stroops = \"{min}\" }},\n"
                ),
                1,
            );
        }
        // The fixture's protected Testnet body matches only the actual chain.
        assert!(raw.contains(&format!("tool = \"{tool}\", chain = \"stellar:testnet\"")));
        assert!(!raw.contains("stellar:mainnet"));
        if let Some(cap) = both_tools {
            let start = raw.find("[[rules]]").unwrap();
            let rule = &raw[start..];
            raw = format!(
                "{}{}\n{}",
                &raw[..start],
                rule.replace(AUTHENTICATED_TOOL, CREATE_TOOL),
                rule.replace("max_stroops = \"100\"", &format!("max_stroops = \"{cap}\""))
            );
        }
        f.write_signed(&raw);
        let policy = f.current_policy();
        let enablement = enabled(&f, &policy, ENABLEMENT_NONCE);
        let server = testnet_server(&source).await;
        if setup.payee == Payee::MuxedContract {
            mount_protocol_30(&server).await;
        }
        if setup.floor.is_some() {
            mount_readiness(&server).await;
        }
        let context =
            checked(&f).with_test_transport_routes(&[("rpc.example.invalid", &server.uri())]);
        let client = context.primary_client().unwrap();
        let agent = consumer_signer(&f, EnrolledRole::Agent);
        let key = &f.profile().policy_window_state_key_id;
        crate::keyring::rotate_keyring_secret_32(&key.service, &key.account).unwrap();
        let store = PersistedWindowStore::at_path(f.home().join("soroban-window"));
        let root = transfer(contract, account(agent.public_key()), payee, amount(10));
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
        if setup.floor.is_some() {
            clock.set(now - COVERAGE_LEAD_MS);
            store.record_and_persist(f.profile(), &[]).unwrap();
            clock.set(now);
        }
        let link = retain(
            &f,
            &store,
            &proof,
            inbox.get(&entry.approval_nonce).unwrap(),
            None,
        );
        let asset = stellar_strkey::Contract(contract).to_string().to_string();
        let funded = Funded(now);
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
                    amount: Some(if both_tools == Some(5) { 5 } else { 10 }),
                    asset: Some(asset),
                    destination: Some(destination),
                })),
                // The operator's decision precedes resolution; the resolver
                // reads the floor itself.
                account_view: setup
                    .floor
                    .map(|_| &funded as &dyn stellar_agent_core::policy::v1::AccountReservesView),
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
            setup,
            clock,
            now,
        };
        if authenticated && consume_message {
            payment.receipt = Some(payment.message_receipt());
        }
        payment
    }

    /// The message facts of the authenticated payment's SEP-10 challenge.
    pub(in crate::mainnet) fn message_facts(home_domain: &str) -> MessageFacts {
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

    pub(in crate::mainnet) fn message_request<'a>(
        &'a self,
        intent: &'a SorobanIntent<'a>,
        facts: &'a MessageFacts,
        authority: &'a MainnetAuthority<'a>,
    ) -> MessageSignRequest<'a, Testnet> {
        MessageSignRequest {
            context: &self.context,
            consumer: MainnetConsumer::X402Authenticated,
            intent,
            message: facts,
            policy: &self.policy,
            enablement: &self.enablement,
            authority,
            audit: audit(&self.f),
            store: &self.store,
            approval_operation: (self.setup.authority == Authority::Approval)
                .then_some(self.link.operation_id),
        }
    }

    pub(in crate::mainnet) fn message_authorization(
        &self,
        facts: &MessageFacts,
    ) -> Authorization<Testnet, crate::mainnet::authorization::MessageSign> {
        let intent = self.intent_for(&self.root);
        let authority = self.authority();
        resolve_message_sign(self.message_request(&intent, facts, &authority)).unwrap()
    }

    /// The production resolver and durable consumption create the receipt.
    pub(in crate::mainnet) fn message_receipt(&self) -> MessageUseReceipt<Testnet> {
        let facts = Self::message_facts(CONSUMER_HOME_DOMAIN);
        let auth = self.message_authorization(&facts);
        consume_message_sign(&self.context, auth, &self.store).unwrap()
    }

    pub(in crate::mainnet) fn another_approval(
        &mut self,
        home: Option<&str>,
        recorded: bool,
    ) -> (ApprovalWitness, Option<OperationLink>) {
        let entry = self.pending_message(home);
        let digest = soroban_intent_digest(&testnet_network_id(), &self.root).unwrap();
        let expectation = ApprovalExpectation {
            kind: ApprovedKind::X402Payment,
            subject: home.map_or_else(
                || approval_subject_x402(&digest),
                |home| approval_subject_x402_authenticated(&digest, home),
            ),
        };
        self.attest_entry(&entry, expectation, recorded)
    }

    fn pending_message(&self, home: Option<&str>) -> PendingApproval {
        PendingApproval::new_x402_pending(
            &testnet_network_id(),
            &self.root,
            home.map(str::to_owned),
            process_uid_for_attestation().unwrap(),
            600_000,
        )
        .unwrap()
    }

    fn attest_entry(
        &mut self,
        entry: &PendingApproval,
        expectation: ApprovalExpectation,
        recorded: bool,
    ) -> (ApprovalWitness, Option<OperationLink>) {
        use stellar_agent_core::approval::{
            ConsentAudit, ConsentAuthorization, PendingApprovalStore, Surface, attest_and_persist,
            mainnet_fixtures::ATTESTATION_KEY,
        };
        let mut inbox = PendingApprovalStore::open(self.f.store_path()).unwrap();
        inbox
            .insert(
                entry.clone(),
                stellar_agent_core::timefmt::now_unix_ms().unwrap(),
            )
            .unwrap();
        let presence = self.f.presence(entry, &self.policy);
        let readiness = audit(&self.f);
        let blob = attest_and_persist(
            &mut inbox,
            entry,
            &ATTESTATION_KEY,
            &self.f.binding(),
            Surface::Cli,
            ConsentAudit::Writer(&mut readiness.writer().lock().unwrap()),
            ConsentAuthorization::Mainnet {
                presence,
                policy: &self.policy,
            },
            |_, _| Err("unexpected grant".to_owned()),
        )
        .unwrap();
        let blob = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(blob.unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        self.now = stellar_agent_core::timefmt::now_unix_ms().unwrap();
        self.clock.set(self.now);
        let witness = verify_approval(
            &inbox,
            self.f.profile(),
            self.f.name(),
            &entry.approval_nonce,
            &blob,
            &expectation,
            &self.policy,
            self.now,
        )
        .unwrap();
        let link = recorded.then(|| {
            retain(
                &self.f,
                &self.store,
                &witness,
                inbox.get(witness.nonce()).unwrap(),
                None,
            )
        });
        (witness, link)
    }

    /// Presents genuine consent whose durable record differs in one signed fact.
    pub(in crate::mainnet) fn approval_record_case(
        &mut self,
        case: &str,
    ) -> (ApprovalWitness, OperationLink) {
        use stellar_agent_core::approval::{ApprovalKind, PendingApprovalStore};
        let (recorded, link) = if case == "kind" {
            let entry = self.f.payment(600_000);
            let ApprovalKind::PaymentSimulated {
                envelope_xdr_b64, ..
            } = &entry.kind
            else {
                unreachable!()
            };
            let expectation = ApprovalExpectation {
                kind: ApprovedKind::Payment,
                subject: stellar_agent_core::approval::subject::approval_subject_classic(
                    envelope_xdr_b64,
                ),
            };
            self.attest_entry(&entry, expectation, true)
        } else {
            self.another_approval(
                Some(if case == "subject" {
                    "other.example.com"
                } else {
                    CONSUMER_HOME_DOMAIN
                }),
                !case.starts_with("waiting"),
            )
        };
        if case.starts_with("waiting") {
            let inbox = PendingApprovalStore::open(self.f.store_path()).unwrap();
            let link = super::final_tests::retain_with_consent(
                &self.f,
                &self.store,
                &recorded,
                inbox.get(recorded.nonce()).unwrap(),
                None,
                false,
            );
            return (recorded, link);
        }
        let mut inbox = PendingApprovalStore::open(self.f.store_path()).unwrap();
        assert!(inbox.remove(recorded.nonce()).unwrap());
        drop(inbox);
        let mut presented = self.pending_message(Some(CONSUMER_HOME_DOMAIN));
        presented.approval_nonce = recorded.nonce().to_owned();
        presented.created_at_unix_ms = recorded.created_at_ms() - u64::from(case == "signed-times");
        presented.expires_at_unix_ms = recorded.expires_at_ms() - u64::from(case == "signed-times");
        let digest = soroban_intent_digest(&testnet_network_id(), &self.root).unwrap();
        let expectation = ApprovalExpectation {
            kind: ApprovedKind::X402Payment,
            subject: approval_subject_x402_authenticated(&digest, CONSUMER_HOME_DOMAIN),
        };
        let witness = self.attest_entry(&presented, expectation, false).0;
        (witness, link.unwrap())
    }

    /// The approval authority of the operator's consent, or the policy
    /// authority of the policy's own `allow`.
    pub(in crate::mainnet) fn authority(&self) -> MainnetAuthority<'_> {
        let witness = (self.setup.authority == Authority::Approval).then_some(&self.proof);
        MainnetAuthority::from_decision(&self.decision, witness).unwrap()
    }

    pub(in crate::mainnet) fn intent_for<'a>(
        &self,
        root: &'a SorobanAuthorizedInvocation,
    ) -> SorobanIntent<'a> {
        SorobanIntent {
            consumer: self.consumer,
            root_invocation: root,
            network_id: testnet_network_id(),
        }
    }

    pub(in crate::mainnet) fn request<'a>(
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

    pub(in crate::mainnet) async fn resolved(&self) -> Authorization<Testnet, IntentUse> {
        let intent = self.intent_for(&self.root);
        let authority = self.authority();
        resolve_soroban_intent(self.request(&intent, &authority))
            .await
            .unwrap()
    }

    pub(in crate::mainnet) async fn consumed(&self) -> IntentUseReceipt<Testnet> {
        let signed = self.resolved().await.into_signed();
        consume_soroban_intent(
            &self.context,
            signed,
            &self.intent_for(&self.root),
            &self.store,
        )
        .unwrap()
    }

    pub(in crate::mainnet) fn wire(&self) -> serde_json::Value {
        let bytes = std::fs::read(self.store.path()).unwrap();
        serde_json::from_slice(&bytes[32..]).unwrap()
    }

    pub(in crate::mainnet) fn bytes(&self) -> Vec<u8> {
        std::fs::read(self.store.path()).unwrap()
    }

    pub(in crate::mainnet) fn adopt_operation(&self) {
        crate::policy_state::OperationRecorder::new(
            &self.store,
            self.context.profile(),
            &mut super::final_tests::Rows,
            "adopt",
        )
        .lookup(&crate::policy_state::BusinessId::parse(self.proof.nonce()).unwrap())
        .unwrap();
    }

    pub(in crate::mainnet) async fn methods(&self) -> Vec<String> {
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
    pub(in crate::mainnet) fn lag_audit_anchor(&self) {
        use std::io::Write as _;
        let mut log = std::fs::OpenOptions::new()
            .append(true)
            .open(&self.f.profile().audit_log_path)
            .unwrap();
        log.write_all(b"{\"unanchored\":true}\n").unwrap();
    }

    /// A second store of the same profile.
    pub(in crate::mainnet) fn other_store(&self) -> PersistedWindowStore {
        PersistedWindowStore::at_path(self.f.home().join("other-window"))
    }

    /// The store's record of `id`, or null.
    pub(in crate::mainnet) fn record(&self, id: AuthorizationId) -> serde_json::Value {
        let id = serde_json::to_value(id).unwrap();
        self.wire()["authorizations"]
            .as_array()
            .unwrap()
            .iter()
            .find(|record| record["id"] == id)
            .cloned()
            .unwrap_or_default()
    }

    /// The records that continue `parent`.
    pub(in crate::mainnet) fn children(&self, parent: AuthorizationId) -> Vec<serde_json::Value> {
        let parent = serde_json::to_value(parent).unwrap();
        self.wire()["authorizations"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|record| record["parent"] == parent)
            .cloned()
            .collect()
    }

    /// What the used intent `parent` keeps through every later refusal:
    /// its record, the window's spend and the approval records with their
    /// consent.
    pub(in crate::mainnet) fn retained(&self, parent: AuthorizationId) -> serde_json::Value {
        let wire = self.wire();
        serde_json::json!({
            "intent": self.record(parent),
            "spend": wire["entries"],
            "consent": wire["approvals"],
        })
    }

    /// The identities a reopened store lists as open now.
    pub(in crate::mainnet) fn reopened_open(&self) -> Vec<AuthorizationId> {
        PersistedWindowStore::at_path(self.store.path().to_path_buf())
            .open_authorizations(self.context.profile(), self.now)
            .unwrap()
            .iter()
            .map(|open| open.id)
            .collect()
    }

    /// A second owner of `header`'s record with a fresh audit proof, as a
    /// replay presents it after the first owner was spent. Production code
    /// cannot copy a header, so only the durable store can refuse it.
    pub(in crate::mainnet) fn replay_header(
        &self,
        header: &crate::mainnet::authorization::Header<Testnet>,
    ) -> crate::mainnet::authorization::Header<Testnet> {
        use crate::mainnet::authorization::{
            AuthorityBinding, ClaimTarget, EndpointBinding, Header, PolicyBinding, SignerBinding,
        };
        Header {
            chain_marker: self.context.chain_marker(),
            claim: ClaimTarget {
                store: header.claim.store.clone(),
                profile: header.claim.profile.clone(),
            },
            id: header.id,
            profile: header.profile.clone(),
            chain: header.chain,
            domain: header.domain,
            consumer: header.consumer,
            endpoint: header.endpoint.as_ref().map(|endpoint| EndpointBinding {
                authority: endpoint.authority.clone(),
                client_id: endpoint.client_id,
            }),
            signer: SignerBinding {
                public_key: header.signer.public_key,
                role: header.signer.role,
            },
            policy: PolicyBinding {
                sequence: header.policy.sequence,
                digest: header.policy.digest,
            },
            enablement_nonce_digest: header.enablement_nonce_digest,
            oracle_scope: header.oracle_scope.clone(),
            authority: AuthorityBinding::of(&header.authority.mint_authority()),
            reservation: header.reservation.as_ref().map(|reservation| {
                crate::policy_state::WindowReservation::for_crate_tests(
                    reservation.id(),
                    reservation.profile(),
                )
            }),
            witness_subject: header.witness_subject,
            submission_anchor: header.submission_anchor.clone(),
            audit: audit(&self.f),
            issued_at_ms: header.issued_at_ms,
            expires_at_ms: header.expires_at_ms,
            bindings_digest: header.bindings_digest,
            operation: header.operation,
            intent_digest: header.intent_digest,
            predecessor: header.predecessor,
        }
    }

    /// A second owner of the signed intent `auth`; see [`Self::replay_header`].
    fn replay_signed(
        &self,
        auth: &Authorization<Testnet, SignedSorobanIntent>,
    ) -> Authorization<Testnet, SignedSorobanIntent> {
        Authorization {
            header: self.replay_header(&auth.header),
            payload: crate::mainnet::authorization::SorobanIntentInner {
                entries: auth.payload.entries.clone(),
                facts: auth.payload.facts,
                authorization_ttl_ms: auth.payload.authorization_ttl_ms,
                binding: auth.payload.binding.clone(),
                nonce: auth.payload.nonce,
                signature_expiration_ledger: auth.payload.signature_expiration_ledger,
            },
        }
    }

    /// A second receipt of the consumed intent `receipt`; see
    /// [`Self::replay_header`].
    fn replay_receipt(&self, receipt: &IntentUseReceipt<Testnet>) -> IntentUseReceipt<Testnet> {
        IntentUseReceipt {
            header: self.replay_header(&receipt.header),
            intent: receipt.intent,
            root: receipt.root,
            facts: receipt.facts,
            authorization_ttl_ms: receipt.authorization_ttl_ms,
            nonce: receipt.nonce,
            signature_expiration_ledger: receipt.signature_expiration_ledger,
        }
    }

    /// A second owner of the child `child`; see [`Self::replay_header`].
    fn replay_child(
        &self,
        child: &Authorization<Testnet, X402Submit>,
    ) -> Authorization<Testnet, X402Submit> {
        Authorization {
            header: self.replay_header(&child.header),
            payload: crate::mainnet::authorization::SubmitInner {
                binding: child.payload.binding.clone(),
                intent_record: child.payload.intent_record,
            },
        }
    }

    /// The operator revokes the approval record of the payment's consent.
    pub(in crate::mainnet) fn revoke_approval(&self) {
        use crate::policy_state::{ApprovalRecorder, ApprovalStatus};
        let id = ApprovalStatus::new(&self.store, self.context.profile())
            .find_by_nonce(self.proof.nonce())
            .unwrap()
            .unwrap()
            .record
            .id;
        let mut rows = Rows;
        ApprovalRecorder::new(&self.store, self.context.profile(), &mut rows, "revoke")
            .revoke(id)
            .unwrap();
    }

    /// A native authorization of `debit` and `fee` stroops from the payer
    /// under the policy's own authority, outside any operation, as another
    /// writer of the store commits one.
    fn native_debit(&self, debit: i64, fee: i64) -> crate::policy_state::MintRequest {
        use crate::mainnet::digest::BindingFacts;
        use crate::policy_state::{DomainBinding, MintAuthority, MintRequest, NativeReservation};
        let decision = MainnetDecision::for_test(
            stellar_agent_core::policy::Decision::Allow,
            None,
            self.policy.digest(),
            self.policy.sequence(),
            0,
            self.context.profile_name(),
            self.context.chain().caip2_str(),
            self.now,
            600_000,
            stellar_agent_core::mainnet::decision::AuthorityScope::Classic,
        );
        let MainnetAuthority::Policy(authority) =
            MainnetAuthority::from_decision(&decision, None).unwrap()
        else {
            unreachable!("an allow without a witness is a policy authority")
        };
        MintRequest {
            pair_policy: stellar_agent_core::profile::receipt::PairExclusionPolicy::Checked,
            chain: self.context.chain(),
            binding: DomainBinding::Transaction {
                unsigned_envelope_sha256: [0xc0; 32],
                tx_hash: [0xc1; 32],
                source: stellar_strkey::ed25519::PublicKey(self.agent.public_key())
                    .to_string()
                    .to_string(),
                sequence: 1,
                max_time: None,
            },
            consumer: MainnetConsumer::CliPay,
            policy_sequence: self.policy.sequence(),
            policy_digest: self.policy.digest(),
            authority: MintAuthority::Policy(authority.binding()),
            chain_deadline_ms: None,
            restriction_end_ms: None,
            authorization_ttl_ms: 120_000,
            bindings: BindingFacts {
                endpoint: None,
                signer: self.agent.fact_digest(),
                policy: self.policy.fact_digest(),
                enablement: self.enablement.fact_digest(),
                witness: None,
                reservation: None,
                authority: authority.binding().digest(),
                audit: audit(&self.f).fact_digest(),
                restriction: None,
            },
            holds: vec![],
            parent: None,
            operation: None,
            intent_digest: None,
            predecessor: None,
            approval_operation: None,
            native_reservation: Some(NativeReservation {
                debit_stroops: debit,
                fee_stroops: fee,
            }),
            floor: None,
        }
    }
}

/// The fixture label of `case` for `consumer`.
fn label(case: &str, consumer: MainnetConsumer) -> String {
    let case = case.replace(' ', "-");
    if consumer == MainnetConsumer::X402Authenticated {
        format!("{case}-auth")
    } else {
        case
    }
}

/// Both x402 consumers.
const CONSUMERS: [MainnetConsumer; 2] = [
    MainnetConsumer::X402Create,
    MainnetConsumer::X402Authenticated,
];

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

/// Both consumers resolve on the actual chain under the operator's approval
/// and under the policy's own authority, for an account payee, a contract
/// payee and the admitted muxed contract payee: the signed rule matches
/// only Testnet, the intent digest uses the Testnet network id over the
/// full payee, the record keeps the authority it was minted under, an
/// authenticated payment names its used message record as parent, and the
/// native reservation follows the actual network's native asset contract.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn soroban_intent_evaluates_and_mints_on_actual_chain() {
    let mut cases = Vec::new();
    for consumer in CONSUMERS {
        for authority in [Authority::Approval, Authority::Policy] {
            for (payee, contract) in [
                (Payee::Account, TOKEN),
                (Payee::Account, native_sac()),
                (Payee::Contract, TOKEN),
                (Payee::MuxedContract, TOKEN),
            ] {
                cases.push(Setup {
                    consumer,
                    contract,
                    payee,
                    authority,
                    floor: None,
                });
            }
        }
    }
    assert_eq!(cases.len(), 16);
    for (n, setup) in cases.into_iter().enumerate() {
        let p = Payment::with(&format!("soroban-mint-{n}"), setup).await;
        let auth = p.resolved().await;
        let SorobanAuthorizedFunction::ContractFn(call) = &p.root.function else {
            unreachable!()
        };
        if setup.payee == Payee::MuxedContract {
            assert!(
                matches!(
                    &call.args[1],
                    ScVal::Address(ScAddress::MuxedContract(muxed)) if muxed.id == PAYEE_MUX_ID
                ),
                "{setup:?}"
            );
        }
        let digest = soroban_intent_digest(&testnet_network_id(), &p.root).unwrap();
        assert_eq!(
            auth.payload.binding,
            crate::policy_state::DomainBinding::Soroban {
                intent_digest: digest
            },
            "{setup:?}"
        );
        assert_eq!(auth.header.consumer, setup.consumer, "{setup:?}");
        assert!(!auth.payload.entries.is_empty(), "{setup:?}");
        assert_eq!(
            (auth.payload.nonce, auth.payload.signature_expiration_ledger),
            (NONCE, EXPIRATION_LEDGER)
        );
        let record = p.record(auth.id());
        assert_eq!(record["state"], "open", "{setup:?}");
        assert_eq!(record["chain"], "stellar:testnet", "{setup:?}");
        match setup.authority {
            Authority::Approval => {
                assert_eq!(record["approval_nonce"], p.proof.nonce(), "{setup:?}");
                assert!(record["policy_authority"].is_null(), "{setup:?}");
            }
            Authority::Policy => {
                assert!(record["approval_nonce"].is_null(), "{setup:?}");
                assert_eq!(
                    record["policy_authority"]["policy_digest"],
                    stellar_agent_core::hex::encode(&p.policy.digest()),
                    "{setup:?}"
                );
                assert_eq!(
                    record["policy_authority"]["policy_sequence"],
                    p.policy.sequence(),
                    "{setup:?}"
                );
            }
        }
        match &p.receipt {
            Some(receipt) => assert_eq!(
                record["parent"],
                serde_json::to_value(receipt.id()).unwrap(),
                "{setup:?}"
            ),
            None => assert!(record["parent"].is_null(), "{setup:?}"),
        }
        let reservation = &record["native_reservation"];
        let expected_debit = if setup.contract == native_sac() {
            "10"
        } else {
            "0"
        };
        assert_eq!(
            reservation["debit_stroops"].to_string().trim_matches('"'),
            expected_debit,
            "{setup:?}: {reservation}"
        );
        assert_eq!(
            p.methods().await,
            ["getNetwork", "getLedgerEntries"],
            "{setup:?}: the endpoint probe and the payer read, and no floor read"
        );
    }
}

/// The intent's `balance_floor` reads readiness and the payer's observed
/// balance after the payer read, for both consumers under either
/// authority. A funded floor mints the native reservation. A floor above
/// the balance after the payment refuses with that balance and mints
/// nothing. A native debit another writer commits between the floor read
/// and the locked mint refuses there, and only that debit is stored.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn soroban_intent_floor_reads_and_admits_on_actual_chain() {
    use stellar_agent_core::policy::DenyReason;
    const FLOOR_READS: [&str; 5] = [
        "getNetwork",
        "getLedgerEntries",
        "getHealth",
        "getLedgers",
        "getLedgerEntries",
    ];
    let refused_floor = |min: i64, after: i64| {
        MainnetAuthorizationError::PolicyDenied(Box::new(DenyReason::AccountFloorRefused {
            min_stroops: i128::from(min),
            balance_after_stroops: i128::from(after),
        }))
    };
    for consumer in CONSUMERS {
        for authority in [Authority::Approval, Authority::Policy] {
            let setup = |floor: i64| Setup {
                consumer,
                contract: native_sac(),
                payee: Payee::Account,
                authority,
                floor: Some(floor),
            };
            let case = format!("soroban-floor-{authority:?}").to_lowercase();
            // Funded: the payment of 10 leaves the balance above the floor.
            let p = Payment::with(&label(&format!("{case}-funded"), consumer), setup(1)).await;
            let auth = p.resolved().await;
            let record = p.record(auth.id());
            assert_eq!(record["state"], "open", "{consumer:?} {authority:?}");
            assert_eq!(
                record["native_reservation"]["debit_stroops"]
                    .to_string()
                    .trim_matches('"'),
                "10",
                "{consumer:?} {authority:?}"
            );
            assert_eq!(p.methods().await, FLOOR_READS, "{consumer:?} {authority:?}");
            drop((auth, p));

            // Refused: the balance after the payment lies one stroop below.
            let min = PAYER_BALANCE_STROOPS - 10 + 1;
            let p = Payment::with(&label(&format!("{case}-refused"), consumer), setup(min)).await;
            let before = p.bytes();
            let intent = p.intent_for(&p.root);
            let resolved = {
                let authority = p.authority();
                resolve_soroban_intent(p.request(&intent, &authority)).await
            };
            assert_eq!(
                resolved.unwrap_err(),
                refused_floor(min, PAYER_BALANCE_STROOPS - 10),
                "{consumer:?} {authority:?}"
            );
            assert_eq!(p.bytes(), before, "{consumer:?} {authority:?}: no mint");
            assert_eq!(p.methods().await, FLOOR_READS, "{consumer:?} {authority:?}");
            drop(p);

            // Competing: the read admits, the locked mint counts the 50
            // stroops another writer committed after the read.
            let min = PAYER_BALANCE_STROOPS - 10 - 25;
            let p = Payment::with(&label(&format!("{case}-competing"), consumer), setup(min)).await;
            let records = p.wire()["authorizations"].as_array().map_or(0, Vec::len);
            let competing = p.native_debit(40, 10);
            let (store, profile) = (p.store.clone(), p.context.profile().clone());
            enabled::competing_writer::arm(move || {
                store.mint_authorization(&profile, &competing).unwrap();
            });
            let intent = p.intent_for(&p.root);
            let resolved = {
                let authority = p.authority();
                resolve_soroban_intent(p.request(&intent, &authority)).await
            };
            assert_eq!(
                resolved.unwrap_err(),
                refused_floor(min, PAYER_BALANCE_STROOPS - 10 - 50),
                "{consumer:?} {authority:?}"
            );
            let wire = p.wire();
            let stored = wire["authorizations"].as_array().unwrap();
            assert_eq!(stored.len(), records + 1, "{consumer:?} {authority:?}");
            assert_eq!(
                stored.last().unwrap()["consumer"],
                "cli_pay",
                "{consumer:?} {authority:?}: only the competing debit"
            );
        }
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
    let auth_authority = auth.authority();
    let mut intent = auth.intent_for(&auth.root);
    intent.consumer = MainnetConsumer::X402Create;
    assert_eq!(
        refused(resolve_soroban_intent(auth.request(&intent, &auth_authority)).await),
        P::ConsumerMismatch,
        "a plain request with a message receipt is never routed as authenticated"
    );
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
        // Another store of the profile refuses for both consumers; an
        // authenticated intent continues its used message record there.
        let consumers: &[MainnetConsumer] = if other_store {
            &CONSUMERS
        } else {
            &[MainnetConsumer::X402Create]
        };
        for &consumer in consumers {
            let p = Payment::new(&label(&format!("soroban-use-{case}"), consumer), consumer).await;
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
                "{case} {consumer:?}"
            );
            assert_eq!(
                p.bytes(),
                before,
                "{case} {consumer:?}: the record stays open"
            );
            assert!(
                !other.path().exists(),
                "{case} {consumer:?}: the other store is untouched"
            );
        }
    }
}

/// A root invocation the approval never covered.
fn changed_root() -> &'static SorobanAuthorizedInvocation {
    static ROOT: std::sync::OnceLock<SorobanAuthorizedInvocation> = std::sync::OnceLock::new();
    ROOT.get_or_init(|| transfer(TOKEN, account([1; 32]), account([2; 32]), amount(12)))
}

/// The final envelope of a submission case.
#[derive(Clone, Copy)]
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
        // Another store of the profile refuses for both consumers; an
        // authenticated receipt continues its used message record there.
        let consumers: &[MainnetConsumer] = if case.other_store {
            &CONSUMERS
        } else {
            &[MainnetConsumer::X402Create]
        };
        for &consumer in consumers {
            let name = case.name;
            let p = Payment::new(
                &label(&format!("soroban-submit-{name}"), consumer),
                consumer,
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
                "{name} {consumer:?}"
            );
            assert_eq!(p.bytes(), before, "{name} {consumer:?}: no child is minted");
            assert!(
                !other.path().exists(),
                "{name} {consumer:?}: the other store is untouched"
            );
        }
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

    let cases: [(&str, ReleaseFault, bool, bool, bool, P); 13] = [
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
        (
            "store before envelope",
            |_| {},
            true,
            true,
            false,
            P::StoreMismatch,
        ),
        (
            "store before audit",
            |_| {},
            false,
            true,
            true,
            P::StoreMismatch,
        ),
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
        // Another store of the profile refuses for both consumers; an
        // authenticated child continues an intent that continues its used
        // message record.
        let consumers: &[MainnetConsumer] = if other_store {
            &CONSUMERS
        } else {
            &[MainnetConsumer::X402Create]
        };
        for &consumer in consumers {
            let p = Payment::new(
                &label(&format!("soroban-release-{case}"), consumer),
                consumer,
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
                "{case} {consumer:?}"
            );
            assert_eq!(
                p.bytes(),
                before,
                "{case} {consumer:?}: the child stays open and the intent keeps its spend"
            );
            assert!(
                !other.path().exists(),
                "{case} {consumer:?}: the other store is untouched"
            );
        }
    }
}

/// The child derivation of the used intent `receipt` names, in `store`, from
/// the final envelope that carries the enrolled account's signed entry.
fn derive_in(
    p: &Payment,
    receipt: IntentUseReceipt<Testnet>,
    store: &PersistedWindowStore,
) -> Result<Authorization<Testnet, X402Submit>, MainnetAuthorizationError> {
    let entries = signed(p);
    resolve_soroban_submit(SorobanSubmitRequest {
        context: &p.context,
        receipt,
        final_envelope_xdr: &p.envelope(&entries),
        signed_auth_entries: &entries,
        store,
    })
}

/// The one child [`derive_in`] the payment's store derives, with its final
/// envelope.
fn derive(
    p: &Payment,
    receipt: IntentUseReceipt<Testnet>,
) -> (Authorization<Testnet, X402Submit>, String) {
    let child = derive_in(p, receipt, &p.store).unwrap();
    (child, p.envelope(&signed(p)))
}

/// After the release, a reopened store refuses every replay of the
/// continuation, for both consumers: the consumed intent, a second child of
/// the used intent and the consumed release. Each refusal writes nothing,
/// and the used intent keeps its one child, its spend and the spent consent.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn soroban_continuation_replays_refuse_after_reopening() {
    for consumer in CONSUMERS {
        let p = Payment::new(&label("soroban-replay", consumer), consumer).await;
        let signed_intent = p.resolved().await.into_signed();
        let intent_replay = p.replay_signed(&signed_intent);
        let intent = p.intent_for(&p.root);
        let receipt = consume_soroban_intent(&p.context, signed_intent, &intent, &p.store).unwrap();
        let parent = receipt.header.id;
        let receipt_replay = p.replay_receipt(&receipt);
        let (child, envelope) = derive(&p, receipt);
        let child_id = child.id();
        let child_replay = p.replay_child(&child);
        consume_soroban_submit(&p.context, child, &envelope, &p.store).unwrap();
        let committed = p.bytes();
        let kept = p.retained(parent);
        assert_eq!(kept["intent"]["state"], "used", "{consumer:?}");
        assert_eq!(p.record(child_id)["state"], "used", "{consumer:?}");

        let reopened = PersistedWindowStore::at_path(p.store.path().to_path_buf());
        assert_eq!(
            refused(consume_soroban_intent(
                &p.context,
                intent_replay,
                &intent,
                &reopened
            )),
            P::NotOpen,
            "{consumer:?}: the intent is consumed once"
        );
        assert_eq!(
            refused(derive_in(&p, receipt_replay, &reopened)),
            P::IntentRecordMismatch,
            "{consumer:?}: the used intent has one child"
        );
        assert_eq!(
            refused(consume_soroban_submit(
                &p.context,
                child_replay,
                &envelope,
                &reopened
            )),
            P::NotOpen,
            "{consumer:?}: the payload is released once"
        );
        assert_eq!(p.bytes(), committed, "{consumer:?}: no replay writes");
        assert_eq!(p.retained(parent), kept, "{consumer:?}");
        assert_eq!(p.children(parent).len(), 1, "{consumer:?}");
        assert!(p.reopened_open().is_empty(), "{consumer:?}");
    }
}

/// A store write that fails at intent consumption, child derivation or
/// release commits nothing, for both consumers: the reopened store holds
/// the image before the step, the used intent keeps its spend and the spent
/// consent, and a second owner of the same record then completes the step
/// once.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn soroban_continuation_write_failures_commit_nothing() {
    use crate::policy_state::store::fail_store_writes;
    for consumer in CONSUMERS {
        // Intent consumption.
        let p = Payment::new(&label("soroban-fail-use", consumer), consumer).await;
        let signed_intent = p.resolved().await.into_signed();
        let id = signed_intent.id();
        let retry = p.replay_signed(&signed_intent);
        let intent = p.intent_for(&p.root);
        let before = p.bytes();
        let failed = {
            let _failing = fail_store_writes();
            consume_soroban_intent(&p.context, signed_intent, &intent, &p.store)
        };
        assert_eq!(refused(failed), P::StoreUnavailable, "{consumer:?}");
        assert_eq!(p.bytes(), before, "{consumer:?}: the image before the step");
        assert!(p.reopened_open().contains(&id), "{consumer:?}");
        consume_soroban_intent(&p.context, retry, &intent, &p.store).unwrap();
        assert_eq!(p.record(id)["state"], "used", "{consumer:?}");
        drop(p);

        // Child derivation.
        let p = Payment::new(&label("soroban-fail-derive", consumer), consumer).await;
        let receipt = p.consumed().await;
        let parent = receipt.header.id;
        let retry = p.replay_receipt(&receipt);
        let kept = p.retained(parent);
        let before = p.bytes();
        let failed = {
            let _failing = fail_store_writes();
            derive_in(&p, receipt, &p.store)
        };
        assert_eq!(refused(failed), P::StoreUnavailable, "{consumer:?}");
        assert_eq!(p.bytes(), before, "{consumer:?}: no child");
        assert!(p.children(parent).is_empty(), "{consumer:?}");
        derive_in(&p, retry, &p.store).unwrap();
        assert_eq!(p.children(parent).len(), 1, "{consumer:?}");
        assert_eq!(
            p.retained(parent),
            kept,
            "{consumer:?}: the child adds no debit"
        );
        drop(p);

        // Release.
        let p = Payment::new(&label("soroban-fail-release", consumer), consumer).await;
        let receipt = p.consumed().await;
        let parent = receipt.header.id;
        let (child, envelope) = derive(&p, receipt);
        let child_id = child.id();
        let retry = p.replay_child(&child);
        let kept = p.retained(parent);
        let before = p.bytes();
        let failed = {
            let _failing = fail_store_writes();
            consume_soroban_submit(&p.context, child, &envelope, &p.store)
        };
        assert_eq!(refused(failed), P::StoreUnavailable, "{consumer:?}");
        assert_eq!(p.bytes(), before, "{consumer:?}: the child stays open");
        assert!(p.reopened_open().contains(&child_id), "{consumer:?}");
        consume_soroban_submit(&p.context, retry, &envelope, &p.store).unwrap();
        assert_eq!(p.record(child_id)["state"], "used", "{consumer:?}");
        assert_eq!(
            p.retained(parent),
            kept,
            "{consumer:?}: the release frees no spend"
        );
        assert_eq!(p.children(parent).len(), 1, "{consumer:?}");
    }
}

/// Expiry at each boundary refuses with the store's refusal and gives no
/// release or new authority, for both consumers: an intent past its
/// lifetime is not consumed, a used intent past its approval mints no
/// child, and a child past its lifetime releases nothing. The used intent
/// keeps its spend and the spent consent, also after a later store write
/// sweeps the expired child.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn soroban_continuation_expiry_refuses_each_boundary() {
    for consumer in CONSUMERS {
        // Intent consumption.
        let p = Payment::new(&label("soroban-expire-use", consumer), consumer).await;
        let signed_intent = p.resolved().await.into_signed();
        let id = signed_intent.id();
        p.clock.set(signed_intent.header.expires_at_ms);
        let intent = p.intent_for(&p.root);
        let before = p.bytes();
        assert_eq!(
            refused(consume_soroban_intent(
                &p.context,
                signed_intent,
                &intent,
                &p.store
            )),
            P::NotOpen,
            "{consumer:?}"
        );
        assert_eq!(p.bytes(), before, "{consumer:?}: nothing is consumed");
        assert_eq!(p.record(id)["state"], "open", "{consumer:?}");
        drop(p);

        // Child derivation.
        let p = Payment::new(&label("soroban-expire-derive", consumer), consumer).await;
        let receipt = p.consumed().await;
        let parent = receipt.header.id;
        let kept = p.retained(parent);
        p.clock.set(receipt.header.authority.expires_at_ms());
        let before = p.bytes();
        assert_eq!(
            refused(derive_in(&p, receipt, &p.store)),
            P::ApprovalExpired,
            "{consumer:?}"
        );
        assert_eq!(p.bytes(), before, "{consumer:?}: no child");
        assert!(p.children(parent).is_empty(), "{consumer:?}");
        assert_eq!(p.retained(parent), kept, "{consumer:?}");
        drop(p);

        // Release.
        let p = Payment::new(&label("soroban-expire-release", consumer), consumer).await;
        let receipt = p.consumed().await;
        let parent = receipt.header.id;
        let (child, envelope) = derive(&p, receipt);
        let child_id = child.id();
        let kept = p.retained(parent);
        p.clock.set(child.header.expires_at_ms);
        let before = p.bytes();
        assert_eq!(
            refused(consume_soroban_submit(
                &p.context, child, &envelope, &p.store
            )),
            P::NotOpen,
            "{consumer:?}"
        );
        assert_eq!(p.bytes(), before, "{consumer:?}: nothing is released");
        // A later store write sweeps the expired child; the used intent
        // keeps its spend and the spent consent.
        assert_eq!(
            invalidate_unconsumed(
                &p.store,
                &p.context,
                child_id,
                InvalidationStage::PayloadReleaseRefused
            ),
            Err(MainnetAuthorizationError::Refused(P::NotOpen)),
            "{consumer:?}"
        );
        assert_eq!(p.record(child_id)["state"], "expired", "{consumer:?}");
        assert_eq!(p.retained(parent), kept, "{consumer:?}");
        assert_eq!(p.children(parent).len(), 1, "{consumer:?}");
    }
}

/// Revocation at each boundary gives no release or new authority, for both
/// consumers. An invalidated intent is not consumed. An intent whose
/// approval is revoked before its consumption is consumed and mints no
/// child. A revoked approval mints no child of the used intent. An
/// invalidated child releases nothing. A child whose approval is revoked
/// after its mint releases nothing from a reopened store and stays open. The
/// used intent keeps its spend and the consent record, and keeps its one
/// child, so a second child refuses.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn soroban_continuation_revocation_refuses_each_boundary() {
    use stellar_agent_core::policy::v1::criteria::state_store::{PolicyStateStore, WindowLimit};

    for consumer in CONSUMERS {
        // Intent consumption of an invalidated intent.
        let p = Payment::new(&label("soroban-revoke-use", consumer), consumer).await;
        let signed_intent = p.resolved().await.into_signed();
        let id = signed_intent.id();
        invalidate_unconsumed(
            &p.store,
            &p.context,
            id,
            InvalidationStage::IntentConsumeRefused,
        )
        .unwrap();
        let intent = p.intent_for(&p.root);
        let before = p.bytes();
        assert_eq!(
            refused(consume_soroban_intent(
                &p.context,
                signed_intent,
                &intent,
                &p.store
            )),
            P::NotOpen,
            "{consumer:?}"
        );
        assert_eq!(p.bytes(), before, "{consumer:?}: nothing is consumed");
        assert_eq!(p.record(id)["state"], "invalidated", "{consumer:?}");
        drop(p);

        // The entry's signing authority has been relinquished. Consumption
        // retains the spend; the revoked approval permits no child.
        let p = Payment::new(&label("soroban-revoke-approval-use", consumer), consumer).await;
        let signed_intent = p.resolved().await.into_signed();
        let id = signed_intent.id();
        let payment_key = signed_intent
            .payload
            .entries
            .iter()
            .find(|entry| matches!(entry.limit(), WindowLimit::Amount { .. }))
            .unwrap()
            .key()
            .clone();
        let calls_key = signed_intent
            .payload
            .entries
            .iter()
            .find(|entry| matches!(entry.limit(), WindowLimit::Count { .. }))
            .unwrap()
            .key()
            .clone();
        let expected_payment = 10;
        let expected_calls = 1;
        p.revoke_approval();
        assert_eq!(
            p.wire()["approvals"]["records"][0]["state"],
            "revoked",
            "{consumer:?}"
        );
        let consent = p.wire()["approvals"]["records"][0]["consent"].clone();
        assert!(consent.is_object(), "{consumer:?}");
        let assert_retained = |store: &PersistedWindowStore| {
            let state = PolicyStateStore::new();
            store
                .load_into_at(p.f.name(), p.context.profile(), &state, p.now)
                .unwrap();
            assert_eq!(
                state.query_window(&payment_key, p.now).unwrap().0,
                expected_payment,
                "{consumer:?}: retained payment amount"
            );
            assert_eq!(
                state.query_window(&calls_key, p.now).unwrap().1,
                expected_calls,
                "{consumer:?}: retained call count"
            );
            assert_eq!(
                p.wire()["approvals"]["records"][0]["consent"],
                consent,
                "{consumer:?}: the consent stays"
            );
        };
        let intent = p.intent_for(&p.root);
        let receipt = consume_soroban_intent(&p.context, signed_intent, &intent, &p.store)
            .unwrap_or_else(|error| {
                panic!("{consumer:?}: the consumption retains the spend, got {error:?}")
            });
        assert_retained(&p.store);
        let reopened = PersistedWindowStore::at_path(p.store.path().to_path_buf());
        assert_retained(&reopened);
        let kept = p.retained(id);
        assert_eq!(kept["intent"]["state"], "used", "{consumer:?}");
        let before = p.bytes();
        assert_eq!(
            refused(derive_in(&p, receipt, &p.store)),
            P::ApprovalRevoked,
            "{consumer:?}"
        );
        assert_eq!(p.bytes(), before, "{consumer:?}: no child");
        assert!(p.children(id).is_empty(), "{consumer:?}");
        assert_eq!(p.retained(id), kept, "{consumer:?}");
        drop(p);

        // Child derivation.
        let p = Payment::new(&label("soroban-revoke-derive", consumer), consumer).await;
        let receipt = p.consumed().await;
        let parent = receipt.header.id;
        let consent = p.wire()["approvals"]["records"][0]["consent"].clone();
        assert!(consent.is_object(), "{consumer:?}");
        p.revoke_approval();
        let wire = p.wire();
        let approval = &wire["approvals"]["records"][0];
        assert_eq!(approval["state"], "revoked", "{consumer:?}");
        assert_eq!(
            approval["consent"], consent,
            "{consumer:?}: the consent stays"
        );
        let kept = p.retained(parent);
        assert_eq!(kept["intent"]["state"], "used", "{consumer:?}");
        let before = p.bytes();
        assert_eq!(
            refused(derive_in(&p, receipt, &p.store)),
            P::ApprovalRevoked,
            "{consumer:?}"
        );
        assert_eq!(p.bytes(), before, "{consumer:?}: no child");
        assert!(p.children(parent).is_empty(), "{consumer:?}");
        drop(p);

        // Release of an invalidated child.
        let p = Payment::new(&label("soroban-revoke-release", consumer), consumer).await;
        let receipt = p.consumed().await;
        let parent = receipt.header.id;
        let second = p.replay_receipt(&receipt);
        let (child, envelope) = derive(&p, receipt);
        let child_id = child.id();
        let kept = p.retained(parent);
        invalidate_unconsumed(
            &p.store,
            &p.context,
            child_id,
            InvalidationStage::PayloadReleaseRefused,
        )
        .unwrap();
        assert_eq!(
            p.retained(parent),
            kept,
            "{consumer:?}: the invalidation frees no spend"
        );
        let before = p.bytes();
        assert_eq!(
            refused(consume_soroban_submit(
                &p.context, child, &envelope, &p.store
            )),
            P::NotOpen,
            "{consumer:?}"
        );
        let reopened = PersistedWindowStore::at_path(p.store.path().to_path_buf());
        assert_eq!(
            refused(derive_in(&p, second, &reopened)),
            P::IntentRecordMismatch,
            "{consumer:?}: the invalidated child stays the one child"
        );
        assert_eq!(p.bytes(), before, "{consumer:?}");
        assert_eq!(p.record(child_id)["state"], "invalidated", "{consumer:?}");
        assert_eq!(p.children(parent).len(), 1, "{consumer:?}");
        drop(p);

        // Release after the approval is revoked once the child is minted.
        let p = Payment::new(
            &label("soroban-revoke-approval-release", consumer),
            consumer,
        )
        .await;
        let receipt = p.consumed().await;
        let parent = receipt.header.id;
        let second = p.replay_receipt(&receipt);
        let (child, envelope) = derive(&p, receipt);
        let child_id = child.id();
        let consent = p.wire()["approvals"]["records"][0]["consent"].clone();
        assert!(consent.is_object(), "{consumer:?}");
        p.revoke_approval();
        let wire = p.wire();
        let approval = &wire["approvals"]["records"][0];
        assert_eq!(approval["state"], "revoked", "{consumer:?}");
        assert_eq!(
            approval["consent"], consent,
            "{consumer:?}: the consent stays"
        );
        let kept = p.retained(parent);
        assert_eq!(kept["intent"]["state"], "used", "{consumer:?}");
        let open = p.record(child_id);
        assert_eq!(open["state"], "open", "{consumer:?}");
        let before = p.bytes();
        let reopened = PersistedWindowStore::at_path(p.store.path().to_path_buf());
        assert_eq!(
            refused(consume_soroban_submit(
                &p.context, child, &envelope, &reopened
            )),
            P::ApprovalRevoked,
            "{consumer:?}: a revoked approval releases nothing"
        );
        assert_eq!(p.record(child_id), open, "{consumer:?}: the child stays");
        assert_eq!(
            p.retained(parent),
            kept,
            "{consumer:?}: the parent, its spend and the consent stay"
        );
        assert_eq!(
            refused(derive_in(&p, second, &reopened)),
            P::ApprovalRevoked,
            "{consumer:?}: no second child"
        );
        assert_eq!(p.bytes(), before, "{consumer:?}: nothing is written");
        assert_eq!(p.children(parent).len(), 1, "{consumer:?}");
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
