//! Payload domain, authorization, and trusted-signer binding tests.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "unit tests; a failed setup is a failed test"
)]

use stellar_agent_core::profile::caip2::{Caip2, TESTNET_PASSPHRASE};
use stellar_agent_soroban_auth::{AuthCredentialsVersion, build_auth_preimage};
use stellar_xdr::{
    ContractId, ContractIdPreimage, ContractIdPreimageFromAddress, FeeBumpTransaction,
    FeeBumpTransactionEnvelope, FeeBumpTransactionExt, FeeBumpTransactionInnerTx,
    HashIdPreimageContractId, InvokeContractArgs, Memo, MuxedAccount, Preconditions, ScAddress,
    SequenceNumber, SorobanAuthorizedFunction, SorobanAuthorizedInvocation, Transaction,
    TransactionExt, TransactionV0, TransactionV0Envelope, TransactionV0Ext, TransactionV1Envelope,
    Uint256, VecM,
};

use super::*;
use crate::submit::bytes_to_hex;

/// The SEP-23 hash of [`kat_tx_envelope`] under the testnet passphrase,
/// a fixed vector of the `ENVELOPE_TYPE_TX` signature payload.
const KAT_TX: &str = "fc59ffb4787862170d118466cb791eb39d1b81991409a4c3e2ac3c34bdd1c97d";
/// The SEP-23 hash of [`kat_fee_bump_envelope`] under the testnet
/// passphrase, a fixed vector of the `ENVELOPE_TYPE_TX_FEE_BUMP` signature
/// payload.
const KAT_FEE_BUMP: &str = "89ac70849a33bb0e68b6bd431ee3cf8d08c6f8d3dcc54b6f505a604c7c52323c";
/// The Soroban type-9 hash from `interop/stellar-sdk-v17/fixtures/preimage-v1.json`.
const KAT_SOROBAN_V1: &str = "8342ba9ef21d83707eac0f45fbdf82300caec51cac145873055bbe4f56faa77b";
/// The Soroban type-10 hash from `interop/stellar-sdk-v17/fixtures/preimage-v2.json`.
const KAT_SOROBAN_V2: &str = "a6f0c79a6a11035a32e99cb4d17a7e473666bc8e51c1464d8cc5ba29c7a01fd3";
/// The SEP-53 digest of `"Hello, World!"`.
const KAT_SEP53: &str = "d52eb59c06bb510d065997ff93077068eed0a486c20215b5e02e1ab0d2ebea5f";
/// Frozen independent SEP-23 hash of the deterministic Testnet authorized transfer.
const FROZEN_TESTNET_TX: &str = "6c7d754d9cfa389ab93bdd9ff425420d01b5ba40b84b7645420652d3b6446588";
/// Frozen independent Soroban type-9 hash of the deterministic Testnet authorized transfer.
const FROZEN_TESTNET_SOROBAN_V1: &str =
    "887f4414a29fbf5e9e455beb7109c54228e71bb182287806c78b455f64088f03";
/// Frozen independent Soroban type-10 hash of the deterministic Testnet authorized transfer.
const FROZEN_TESTNET_SOROBAN_V2: &str =
    "027217c762ccf07d039c210d49a717d9eec34a152ae8c2e7afdce502480a0b7d";
const SDK_PREIMAGE_V1_JSON: &str =
    include_str!("../../../../../interop/stellar-sdk-v17/fixtures/preimage-v1.json");
const SDK_PREIMAGE_V2_JSON: &str =
    include_str!("../../../../../interop/stellar-sdk-v17/fixtures/preimage-v2.json");

pub(crate) const TESTNET_SIGNER_SEED: [u8; 32] = [0x2a; 32];
pub(crate) const TESTNET_OTHER_SEED: [u8; 32] = [0x3b; 32];
pub(crate) const TESTNET_EPHEMERAL: [u8; 32] = [0x7e; 32];
pub(crate) const TESTNET_HOME_DOMAIN: &str = "merchant.example.com";
pub(crate) const TESTNET_TOKEN: [u8; 32] = [3; 32];
pub(crate) const TESTNET_FIXED_NOW: u64 = 1_800_000_000_000;
pub(crate) const TESTNET_NONCE: i64 = -7;
pub(crate) const TESTNET_EXPIRATION_LEDGER: u32 = 1_060;

fn kat_inner() -> TransactionV1Envelope {
    TransactionV1Envelope {
        tx: Transaction {
            source_account: MuxedAccount::Ed25519(Uint256([0x11; 32])),
            fee: 100,
            seq_num: SequenceNumber(4242),
            cond: Preconditions::None,
            memo: Memo::None,
            operations: VecM::default(),
            ext: TransactionExt::V0,
        },
        signatures: VecM::default(),
    }
}

fn kat_tx_envelope() -> TransactionEnvelope {
    TransactionEnvelope::Tx(kat_inner())
}

fn kat_fee_bump() -> FeeBumpTransaction {
    FeeBumpTransaction {
        fee_source: MuxedAccount::Ed25519(Uint256([0x22; 32])),
        fee: 200,
        inner_tx: FeeBumpTransactionInnerTx::Tx(kat_inner()),
        ext: FeeBumpTransactionExt::V0,
    }
}

fn kat_fee_bump_envelope() -> TransactionEnvelope {
    TransactionEnvelope::TxFeeBump(FeeBumpTransactionEnvelope {
        tx: kat_fee_bump(),
        signatures: VecM::default(),
    })
}

fn tx_v0_envelope() -> TransactionEnvelope {
    TransactionEnvelope::TxV0(TransactionV0Envelope {
        tx: TransactionV0 {
            source_account_ed25519: Uint256([0; 32]),
            fee: 100,
            seq_num: SequenceNumber(1),
            time_bounds: None,
            memo: Memo::None,
            operations: VecM::default(),
            ext: TransactionV0Ext::V0,
        },
        signatures: VecM::default(),
    })
}

pub(crate) fn network_id(passphrase: &str) -> [u8; 32] {
    Sha256::digest(passphrase.as_bytes()).into()
}

fn invocation(function: &str) -> SorobanAuthorizedInvocation {
    SorobanAuthorizedInvocation {
        function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
            contract_address: ScAddress::Contract(ContractId(Hash([0xc4; 32]))),
            function_name: function.try_into().unwrap(),
            args: VecM::default(),
        }),
        sub_invocations: VecM::default(),
    }
}

fn soroban_preimage(
    version: AuthCredentialsVersion,
    passphrase: &str,
    address: &ScAddress,
) -> HashIdPreimage {
    build_auth_preimage(
        version,
        network_id(passphrase),
        7,
        1_000,
        address,
        invocation("transfer"),
    )
}

fn contract_id_preimage(passphrase: &str) -> HashIdPreimage {
    HashIdPreimage::ContractId(HashIdPreimageContractId {
        network_id: Hash(network_id(passphrase)),
        contract_id_preimage: ContractIdPreimage::Address(ContractIdPreimageFromAddress {
            address: ScAddress::Contract(ContractId(Hash([0xc4; 32]))),
            salt: Uint256([0; 32]),
        }),
    })
}

fn assert_mainnet_forbidden(error: &WalletError) {
    assert_eq!(error.code(), "network.mainnet_write_forbidden", "{error:?}");
}

fn assert_codec_failed(error: &WalletError) {
    assert_eq!(error.code(), "protocol.xdr_codec_failed", "{error:?}");
}

/// The transaction constructors refuse the mainnet passphrase, for every
/// envelope kind, and `for_envelope` refuses a legacy `TxV0` envelope.
#[test]
fn the_transaction_constructors_refuse_mainnet_and_tx_v0() {
    for envelope in [kat_tx_envelope(), kat_fee_bump_envelope(), tx_v0_envelope()] {
        assert_mainnet_forbidden(
            &TxSigningPayload::for_envelope(&envelope, MAINNET_PASSPHRASE).unwrap_err(),
        );
    }
    for tagged in [
        TransactionSignaturePayloadTaggedTransaction::Tx(kat_inner().tx),
        TransactionSignaturePayloadTaggedTransaction::TxFeeBump(kat_fee_bump()),
    ] {
        assert_mainnet_forbidden(
            &TxSigningPayload::for_tagged(&tagged, MAINNET_PASSPHRASE).unwrap_err(),
        );
    }
    assert_codec_failed(
        &TxSigningPayload::for_envelope(&tx_v0_envelope(), TESTNET_PASSPHRASE).unwrap_err(),
    );
}

/// The testnet payloads are the fixed SEP-23 hashes of a `Tx` and a fee
/// bump, through either constructor, so the typed payloads sign the bytes
/// every Stellar signer signs.
#[test]
fn the_transaction_payloads_match_the_sep23_vectors() {
    let tx = TxSigningPayload::for_envelope(&kat_tx_envelope(), TESTNET_PASSPHRASE).unwrap();
    assert_eq!(bytes_to_hex(tx.as_bytes()), KAT_TX);
    let fee_bump =
        TxSigningPayload::for_envelope(&kat_fee_bump_envelope(), TESTNET_PASSPHRASE).unwrap();
    assert_eq!(bytes_to_hex(fee_bump.as_bytes()), KAT_FEE_BUMP);
    assert_eq!(
        TxSigningPayload::for_tagged(
            &TransactionSignaturePayloadTaggedTransaction::Tx(kat_inner().tx),
            TESTNET_PASSPHRASE,
        )
        .unwrap(),
        tx
    );
    assert_eq!(
        TxSigningPayload::for_tagged(
            &TransactionSignaturePayloadTaggedTransaction::TxFeeBump(kat_fee_bump()),
            TESTNET_PASSPHRASE,
        )
        .unwrap(),
        fee_bump
    );
}

/// A Soroban payload is refused for a mainnet preimage of either type and
/// for a preimage of another type, and is `SHA-256` of the preimage's XDR
/// otherwise.
#[test]
fn the_soroban_payload_refuses_mainnet_and_hashes_the_preimage() {
    let address = ScAddress::Contract(ContractId(Hash([0x5a; 32])));
    for version in [AuthCredentialsVersion::V1, AuthCredentialsVersion::V2] {
        assert_mainnet_forbidden(
            &SorobanAuthPayload::from_preimage(&soroban_preimage(
                version,
                MAINNET_PASSPHRASE,
                &address,
            ))
            .unwrap_err(),
        );
        let preimage = soroban_preimage(version, TESTNET_PASSPHRASE, &address);
        let payload = SorobanAuthPayload::from_preimage(&preimage).unwrap();
        let expected: [u8; 32] = Sha256::digest(preimage.to_xdr(Limits::none()).unwrap()).into();
        assert_eq!(*payload.as_bytes(), expected, "{version:?}");
        assert_eq!(
            *payload.as_bytes(),
            stellar_agent_soroban_auth::auth_signature_payload(&preimage).unwrap(),
            "{version:?}"
        );
    }
    assert_codec_failed(
        &SorobanAuthPayload::from_preimage(&contract_id_preimage(TESTNET_PASSPHRASE)).unwrap_err(),
    );
}

/// A smart-account digest is refused for a mainnet preimage and for a
/// preimage of another type, and is `compute_auth_digest` over the
/// preimage's signature payload and the rule ids otherwise.
#[test]
fn the_smart_account_digest_refuses_mainnet_and_binds_the_rule_ids() {
    let address = ScAddress::Contract(ContractId(Hash([0x5a; 32])));
    let rule_ids_xdr = [0, 0, 0, 0x10, 0, 0, 0, 1, 0, 0, 0, 0];
    assert_mainnet_forbidden(
        &SmartAccountAuthDigest::new(
            &soroban_preimage(AuthCredentialsVersion::V1, MAINNET_PASSPHRASE, &address),
            &rule_ids_xdr,
        )
        .unwrap_err(),
    );
    assert_codec_failed(
        &SmartAccountAuthDigest::new(&contract_id_preimage(TESTNET_PASSPHRASE), &rule_ids_xdr)
            .unwrap_err(),
    );
    let preimage = soroban_preimage(AuthCredentialsVersion::V1, TESTNET_PASSPHRASE, &address);
    let signature_payload: [u8; 32] =
        Sha256::digest(preimage.to_xdr(Limits::none()).unwrap()).into();
    let mut bound = signature_payload.to_vec();
    bound.extend_from_slice(&rule_ids_xdr);
    let expected: [u8; 32] = Sha256::digest(&bound).into();
    assert_eq!(
        *SmartAccountAuthDigest::new(&preimage, &rule_ids_xdr)
            .unwrap()
            .as_bytes(),
        expected
    );
}

/// The message payload is the SEP-53 digest: the 24-byte prefix, and the
/// digest of "Hello, World!" computed independently of this crate.
#[test]
fn the_message_payload_is_the_sep53_digest() {
    assert_eq!(SEP53_MESSAGE_PREFIX, b"Stellar Signed Message:\n");
    assert_eq!(SEP53_MESSAGE_PREFIX.len(), 24);
    assert_eq!(
        bytes_to_hex(MessagePayload::sep53(b"Hello, World!").as_bytes()),
        KAT_SEP53
    );
}

/// Shared protected-Testnet fixtures for both-build checked payload tests.
pub(crate) mod checked_testnet {
    use std::time::Duration;

    use base64::Engine as _;
    use stellar_agent_core::approval::mainnet_fixtures::{
        ALLOWED_DESTINATION, ENABLEMENT_NONCE, MainnetConsentFixture, set_fixture_oracle,
    };
    use stellar_agent_core::approval::subject::{
        approval_subject_x402, approval_subject_x402_authenticated, soroban_intent_digest,
    };
    use stellar_agent_core::approval::witness::{
        ApprovalExpectation, ApprovalWitness, ApprovedKind, verify_approval,
    };
    use stellar_agent_core::approval::{
        ClassicIntent, IntentAsset, IntentBase, IntentPayload, MemoFact, PendingApproval,
        process_uid_for_attestation,
    };
    use stellar_agent_core::asset_id::CanonicalAsset;
    use stellar_agent_core::cross_check::{CrossCheckValue, ThresholdSet};
    use stellar_agent_core::envelope_decode::decode_authoritative_args;
    use stellar_agent_core::mainnet::decision::{
        EvaluationScope, MainnetDecision, MainnetEvaluationRequest, evaluate_mainnet,
    };
    use stellar_agent_core::mainnet::enablement::{EnablementRecord, verify_enablement};
    use stellar_agent_core::mainnet::verified_policy::VerifiedPolicy;
    use stellar_agent_core::policy::v1::{ActionKind, ValueClass, ValueLeg};
    use stellar_agent_core::policy::{McpToolRegistration, ToolDescriptor, ToolValueKind};
    use stellar_agent_core::profile::ProtectionSetting;
    use stellar_agent_core::profile::name::{ProfileNameSource, ResolvedProfileName};
    use stellar_agent_core::profile::schema::{Profile, signer_identity_entry_ref};
    use stellar_agent_core::profile::signer_identity::SignerIdentityRecord;
    use stellar_agent_test_support::EchoIdResponder;
    use stellar_agent_test_support::signed_envelope::{
        SignedTestEnvelope, get_network_result, public_key_for_seed,
    };
    use stellar_agent_test_support::webauthn::fixture_authenticator;
    use stellar_xdr::{
        AccountId, Int128Parts, PublicKey, ReadXdr as _, ScVal, TransactionEnvelope,
    };

    use super::*;
    use crate::clock::TestClockGuard;
    use crate::cross_check::{
        AccountObservation, ClassicInputs, DestinationObservation, MemoObservation,
        PayWitnessInputs, obtain_classic_witness_bound,
    };
    use crate::keyring::{EnrolledRole, EnrolledSigner, enrolled_signer};
    use crate::mainnet::audit_readiness::AuditReadiness;
    use crate::mainnet::authority::MainnetAuthority;
    use crate::mainnet::authorization::{SorobanIntent as IntentUse, Transaction as TxUse};
    use crate::mainnet::message::{MessageFacts, MessageUseReceipt};
    use crate::mainnet::resolve::{
        MessageSignRequest, SorobanIntent as ResolveSorobanIntent, SorobanIntentRequest,
        TxSignRequest, consume_message_sign, resolve_canonical_tx_sign, resolve_message_sign,
        resolve_soroban_intent, resolve_tx_sign,
    };
    use crate::mainnet::{AuthorizationId, MainnetConsumer, MessageDomain};
    use crate::operation_entry::{begin_canonical_attempt, next_attempt_link};
    use crate::policy_state::{
        ApprovalRecorder, BusinessId, ConsentPayload, ConsentRow, IntentSlot, OpenOutcome,
        OpenRequest, OperationAudit, OperationKind, OperationLink, OperationRecorder,
        OperationTool, PendingApprovalFacts, PersistedWindowStore,
    };
    use crate::{
        CheckedWriteContext, MainnetEndpointFlags, NetworkContext, StellarRpcClient, Testnet,
    };

    pub(super) struct NoopAudit;

    impl OperationAudit for NoopAudit {
        fn append(&mut self, _: stellar_agent_core::audit_log::AuditEntry) -> Result<(), String> {
            Ok(())
        }
    }

    pub(crate) fn account_of(key: [u8; 32]) -> ScAddress {
        ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(key))))
    }

    pub(crate) fn signer_pubkey() -> [u8; 32] {
        public_key_for_seed(TESTNET_SIGNER_SEED)
    }

    pub(crate) fn other_pubkey() -> [u8; 32] {
        public_key_for_seed(TESTNET_OTHER_SEED)
    }

    fn protect_testnet_profile(name: &str, p: &mut Profile) {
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

    fn checked_context(f: &MainnetConsentFixture) -> CheckedWriteContext<Testnet> {
        NetworkContext::testnet_write(
            f.profile(),
            &ResolvedProfileName::from_flag(f.name()),
            &f.home().join("profiles"),
            MainnetEndpointFlags::default(),
        )
        .unwrap()
    }

    fn verify_fixture_enablement(
        f: &MainnetConsentFixture,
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

    fn enroll_agent(f: &MainnetConsentFixture) -> EnrolledSigner {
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

    pub(super) fn audit_proof(f: &MainnetConsentFixture) -> AuditReadiness {
        crate::keyring::load_or_mint_secret_32(&f.profile().audit_log_hash_chain_key_id).unwrap();
        crate::mainnet::audit_readiness::audit_readiness(f.profile(), f.name()).unwrap()
    }

    async fn mock_testnet_server(source: &SignedTestEnvelope) -> wiremock::MockServer {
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

    fn testnet_descriptor(name: &'static str) -> ToolDescriptor {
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

    pub(crate) fn native_testnet_sac() -> [u8; 32] {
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

    /// A genuine checked protected-Testnet classic payment fixture pinned at
    /// [`TESTNET_FIXED_NOW`], yielding ordinary and canonical authorizations
    /// over the exact frozen Testnet transfer envelope.
    pub(crate) struct TestnetClassicFixture {
        pub(crate) f: MainnetConsentFixture,
        pub(crate) source: SignedTestEnvelope,
        pub(crate) envelope: TransactionEnvelope,
        pub(crate) _primary: wiremock::MockServer,
        pub(crate) _oracle: wiremock::MockServer,
        pub(crate) context: CheckedWriteContext<Testnet>,
        pub(crate) client: StellarRpcClient,
        pub(crate) policy: VerifiedPolicy,
        pub(crate) enablement: EnablementRecord,
        pub(crate) agent: EnrolledSigner,
        pub(crate) store: PersistedWindowStore,
        pub(crate) witness: crate::cross_check::CrossCheckOutcome,
        pub(crate) decision: MainnetDecision,
        pub(crate) intent: ClassicIntent,
        pub(crate) clock: TestClockGuard,
    }

    impl TestnetClassicFixture {
        pub(crate) async fn new(label: &str) -> Self {
            let f = MainnetConsentFixture::with_profile(label, |p| {
                protect_testnet_profile(label, p);
                p.cross_check_threshold_stroops = 0;
            });
            let source = SignedTestEnvelope::builder(TESTNET_SIGNER_SEED)
                .network_passphrase(TESTNET_PASSPHRASE)
                .time_bounds(0, TESTNET_FIXED_NOW / 1000 + 100)
                .amount_stroops(10)
                .sequence(2)
                .unsigned()
                .build();
            let envelope =
                TransactionEnvelope::from_xdr_base64(source.envelope_xdr(), Limits::none())
                    .unwrap();
            let approving =
                "decision = \"require_approval\"\nallow_opaque_signing = false\nttl_secs = 3600";
            let raw = f
                .policy_body(2, &[&fixture_authenticator()])
                .replace(ALLOWED_DESTINATION, source.destination())
                .replacen(
                    approving,
                    "decision = \"allow\"\nallow_opaque_signing = false",
                    1,
                );
            f.write_signed(&raw);
            let policy = f.current_policy();
            let enablement = verify_fixture_enablement(&f, &policy);
            let primary = mock_testnet_server(&source).await;
            let oracle = mock_testnet_server(&source).await;
            let context = checked_context(&f).with_test_transport_routes(&[
                ("rpc.example.invalid", &primary.uri()),
                ("oracle.example.invalid", &oracle.uri()),
            ]);
            let client = context.primary_client().unwrap();
            let agent = enroll_agent(&f);
            let key = &f.profile().policy_window_state_key_id;
            crate::keyring::rotate_keyring_secret_32(&key.service, &key.account).unwrap();
            let store = PersistedWindowStore::at_path(f.home().join("classic-payload-window"));
            let clock = crate::clock::set_now_ms_for_test(TESTNET_FIXED_NOW);
            let source_view = crate::account::fetch_account(&client, source.source(), &[])
                .await
                .unwrap();
            let witness = obtain_classic_witness_bound(
                context.profile(),
                &context.network_context(),
                CrossCheckValue::Amount {
                    asset: &CanonicalAsset::Native,
                    base_units: 10,
                },
                ClassicInputs::Pay(PayWitnessInputs {
                    source: AccountObservation::from_view(&source_view).unwrap(),
                    destination: DestinationObservation::from_view(source.destination(), None),
                    memo: MemoObservation::Read(false),
                    trustline: None,
                }),
                source.envelope_xdr(),
                &ThresholdSet::from_profile(f.profile()),
                "stellar_pay",
            )
            .await
            .unwrap();
            let args =
                decode_authoritative_args(source.envelope_xdr(), "stellar_pay_commit").unwrap();
            let decision = evaluate_mainnet(
                &policy,
                EvaluationScope::Classic,
                TESTNET_FIXED_NOW,
                MainnetEvaluationRequest {
                    chain_id: Caip2::Testnet.caip2_str(),
                    tool: &testnet_descriptor("stellar_pay"),
                    args: &args,
                    profile: context.profile(),
                    value: None,
                    account_view: None,
                    identity_view: None,
                    counterparty_cache: None,
                    sep10_sessions: None,
                    sep45_sessions: None,
                },
            )
            .unwrap();
            let intent = ClassicIntent::new(
                IntentBase::new(
                    Caip2::Testnet.caip2_str().into(),
                    source.source().into(),
                    policy.digest(),
                    500,
                    MemoFact::None,
                )
                .unwrap(),
                IntentPayload::Pay {
                    destination: source.destination().into(),
                    asset: IntentAsset::Native,
                    amount_stroops: 10,
                },
            )
            .unwrap();
            Self {
                f,
                source,
                envelope,
                _primary: primary,
                _oracle: oracle,
                context,
                client,
                policy,
                enablement,
                agent,
                store,
                witness,
                decision,
                intent,
                clock,
            }
        }

        pub(crate) fn authority(&self) -> MainnetAuthority<'_> {
            MainnetAuthority::from_decision(&self.decision, None).unwrap()
        }

        pub(crate) fn request<'a>(
            &'a self,
            authority: &'a MainnetAuthority<'a>,
            operation: Option<OperationLink>,
        ) -> TxSignRequest<'a, Testnet> {
            TxSignRequest {
                context: &self.context,
                consumer: MainnetConsumer::CliPay,
                unsigned_envelope_xdr: self.source.envelope_xdr(),
                client: &self.client,
                probe_deadline: Duration::from_secs(5),
                witness: self.witness.witness(),
                signer: &self.agent,
                policy: &self.policy,
                enablement: &self.enablement,
                authority,
                audit: audit_proof(&self.f),
                store: &self.store,
                operation,
                restriction: None,
                sac_payment_context: None,
            }
        }

        pub(crate) async fn resolve_ordinary(&self) -> Authorization<Testnet, TxUse> {
            let authority = self.authority();
            resolve_tx_sign(self.request(&authority, None))
                .await
                .unwrap()
        }

        pub(crate) async fn resolve_canonical(
            &self,
            business_id: &str,
        ) -> Authorization<Testnet, TxUse> {
            let slot = IntentSlot::Canonical {
                intent_digest: *self.intent.digest().as_bytes(),
                intent: serde_json::to_value(&self.intent).unwrap(),
            };
            let OpenOutcome::New(handle) =
                OperationRecorder::new(&self.store, self.f.profile(), &mut NoopAudit, "open")
                    .open(&OpenRequest {
                        business_id: Some(BusinessId::parse(business_id).unwrap()),
                        tool: OperationTool::CliPay,
                        kind: OperationKind::Pay,
                        intent: slot,
                        envelope_xdr: Some(self.source.envelope_xdr().to_owned()),
                        prepared_decision: None,
                        rule_ttl_ms: None,
                    })
                    .unwrap()
            else {
                panic!("expected new canonical operation")
            };
            let authority = self.authority();
            let pending = resolve_canonical_tx_sign(
                self.request(&authority, Some(next_attempt_link(&handle))),
            )
            .await
            .unwrap();
            let writer = audit_proof(&self.f).writer().clone();
            let (_, auth) = begin_canonical_attempt(
                &writer,
                "canonical-payload",
                &handle,
                self.source.envelope_xdr(),
                pending,
            )
            .unwrap();
            auth
        }

        pub(crate) fn store_bytes(&self) -> Option<Vec<u8>> {
            std::fs::read(self.store.path()).ok()
        }

        pub(crate) fn store_json(&self) -> serde_json::Value {
            let bytes = self.store_bytes().unwrap();
            serde_json::from_slice(&bytes[32..]).unwrap()
        }

        pub(crate) fn invalidate_unused(&self, id: AuthorizationId) {
            crate::mainnet::resolve::invalidate_unconsumed(
                &self.store,
                &self.context,
                id,
                crate::mainnet::resolve::InvalidationStage::SignRefused,
            )
            .unwrap();
        }
    }

    /// Protected-testnet Soroban intent fixture for both consumers, approval
    /// and policy authorities, and native SAC or non-native token contracts.
    /// Authenticated cases mint and consume a real message authorization.
    pub(crate) struct TestnetSorobanFixture {
        pub(crate) f: MainnetConsentFixture,
        pub(crate) _server: wiremock::MockServer,
        pub(crate) context: CheckedWriteContext<Testnet>,
        pub(crate) client: StellarRpcClient,
        pub(crate) policy: VerifiedPolicy,
        pub(crate) enablement: EnablementRecord,
        pub(crate) agent: EnrolledSigner,
        pub(crate) store: PersistedWindowStore,
        pub(crate) root: SorobanAuthorizedInvocation,
        pub(crate) consumer: MainnetConsumer,
        pub(crate) use_approval: bool,
        pub(crate) proof: ApprovalWitness,
        pub(crate) decision: MainnetDecision,
        pub(crate) link: OperationLink,
        pub(crate) receipt: Option<MessageUseReceipt<Testnet>>,
        pub(crate) nonce: i64,
        pub(crate) expiration_ledger: u32,
        pub(crate) clock: TestClockGuard,
        pub(crate) now: u64,
    }

    impl TestnetSorobanFixture {
        pub(crate) async fn new(
            label: &str,
            consumer: MainnetConsumer,
            use_approval: bool,
            contract: [u8; 32],
            nonce: i64,
        ) -> Self {
            let authenticated = consumer == MainnetConsumer::X402Authenticated;
            let tool = if authenticated {
                "stellar_x402_authenticated_payment"
            } else {
                "stellar_x402_create_payment"
            };
            let f = MainnetConsentFixture::with_profile(label, |p| {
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
                let approving = "decision = \"require_approval\"\nallow_opaque_signing = false\nttl_secs = 3600";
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
            let decision = evaluate_mainnet(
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
                MainnetEvaluationRequest {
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
            let mut fixture = Self {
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
            };
            if authenticated {
                fixture.receipt = Some(fixture.produce_message_receipt());
            }
            fixture
        }

        pub(crate) fn authority(&self) -> MainnetAuthority<'_> {
            let witness = self.use_approval.then_some(&self.proof);
            MainnetAuthority::from_decision(&self.decision, witness).unwrap()
        }

        pub(crate) fn intent(&self) -> ResolveSorobanIntent<'_> {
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

        /// Mints and consumes a real testnet message authorization to produce a
        /// `MessageUseReceipt<Testnet>`.
        pub(crate) fn produce_message_receipt(&self) -> MessageUseReceipt<Testnet> {
            let intent = self.intent();
            let facts = self.message_facts();
            let authority = self.authority();
            let auth = resolve_message_sign(MessageSignRequest {
                approval_operation: self.use_approval.then_some(self.link.operation_id),
                context: &self.context,
                consumer: MainnetConsumer::X402Authenticated,
                intent: &intent,
                message: &facts,
                policy: &self.policy,
                enablement: &self.enablement,
                authority: &authority,
                audit: audit_proof(&self.f),
                store: &self.store,
            })
            .unwrap();
            consume_message_sign(&self.context, auth, &self.store).unwrap()
        }

        pub(crate) async fn resolve_intent(&self) -> Authorization<Testnet, IntentUse> {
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

        pub(crate) fn preimage(&self, version: AuthCredentialsVersion) -> HashIdPreimage {
            build_auth_preimage(
                version,
                network_id(TESTNET_PASSPHRASE),
                self.nonce,
                self.expiration_ledger,
                &account_of(self.agent.public_key()),
                self.root.clone(),
            )
        }

        pub(crate) fn invalidate_unused(&self, id: AuthorizationId) {
            crate::mainnet::resolve::invalidate_unconsumed(
                &self.store,
                &self.context,
                id,
                crate::mainnet::resolve::InvalidationStage::SignRefused,
            )
            .unwrap();
        }

        pub(crate) fn store_bytes(&self) -> Vec<u8> {
            std::fs::read(self.store.path()).unwrap()
        }

        pub(crate) fn store_json(&self) -> serde_json::Value {
            let bytes = self.store_bytes();
            serde_json::from_slice(&bytes[32..]).unwrap()
        }
    }
}

/// Checked payload types preserve their sealed chain, retained ownership
/// and lifetime, redacted `Debug`, and trait absence in both feature states.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn checked_payload_types_preserve_chain_and_ownership() {
    use crate::Testnet;
    use crate::mainnet::authorization::{
        MainnetSorobanIntentAuthorization, MainnetTxSignAuthorization,
    };

    // Compile-only check that Mainnet inference and alias equivalence hold in
    // both feature states without constructing or running a Mainnet value.
    async fn _mainnet_inference_compile_only(
        envelope: &TransactionEnvelope,
        tx_auth: &MainnetTxSignAuthorization,
        preimage: &HashIdPreimage,
        soroban_auth: MainnetSorobanIntentAuthorization,
        signer: &(dyn Signer + Send + Sync),
    ) {
        let _: Result<TxSigningPayload, AuthorizedPathError> =
            TxSigningPayload::authorized(envelope, tx_auth);
        let built: Result<MainnetSorobanAuthPayload, AuthorizedPayloadError> =
            SorobanAuthPayload::authorized(
                preimage,
                MainnetConsumer::X402Create,
                &[0; 32],
                soroban_auth,
            );
        if let Ok(payload) = built {
            let as_generic: AuthorizedSorobanAuthPayload<Mainnet> = payload;
            let _ = as_generic.sign(signer).await;
        }
    }

    // Trait-absence static assertions (no Clone/Copy/Default/serde/From/TryFrom/Deref/AsRef/cross-chain).
    macro_rules! lacks {
        ($target:ty, $bound:path) => {{
            trait Absent<T> {
                fn check() {}
            }
            impl<T: ?Sized> Absent<()> for T {}
            struct Present;
            impl<T: ?Sized + $bound> Absent<Present> for T {}
            let _ = <$target as Absent<_>>::check;
        }};
    }
    macro_rules! check_sealed_traits {
        ($ty:ty) => {
            lacks!($ty, Clone);
            lacks!($ty, Copy);
            lacks!($ty, Default);
            lacks!($ty, serde::Serialize);
            lacks!($ty, serde::de::DeserializeOwned);
            lacks!($ty, From<[u8; 32]>);
            lacks!($ty, TryFrom<[u8; 32]>);
            lacks!($ty, std::ops::Deref);
            lacks!($ty, AsRef<[u8]>);
        };
    }
    check_sealed_traits!(TxSigningPayload);
    check_sealed_traits!(SorobanAuthPayload);
    check_sealed_traits!(AuthorizedSorobanAuthPayload<Testnet>);
    check_sealed_traits!(MainnetSorobanAuthPayload);
    lacks!(
        AuthorizedSorobanAuthPayload<Testnet>,
        AsRef<SorobanAuthPayload>
    );
    lacks!(MainnetSorobanAuthPayload, AsRef<SorobanAuthPayload>);
    lacks!(
        MainnetSorobanAuthPayload,
        From<AuthorizedSorobanAuthPayload<Testnet>>
    );
    lacks!(
        MainnetSorobanAuthPayload,
        TryFrom<AuthorizedSorobanAuthPayload<Testnet>>
    );
    lacks!(
        AuthorizedSorobanAuthPayload<Testnet>,
        From<MainnetSorobanAuthPayload>
    );
    lacks!(
        AuthorizedSorobanAuthPayload<Testnet>,
        TryFrom<MainnetSorobanAuthPayload>
    );
    // MessagePayload and SmartAccountAuthDigest keep Copy/Clone and cannot convert to Tx/Soroban payloads.
    fn assert_copy_clone<T: Copy + Clone>() {}
    assert_copy_clone::<MessagePayload>();
    assert_copy_clone::<SmartAccountAuthDigest>();
    lacks!(TxSigningPayload, From<MessagePayload>);
    lacks!(SorobanAuthPayload, From<MessagePayload>);
    lacks!(SorobanAuthPayload, From<SmartAccountAuthDigest>);

    // Positive generic Testnet transaction payload construction.
    let classic = checked_testnet::TestnetClassicFixture::new("r1-classic").await;
    let tx_auth = classic.resolve_ordinary().await;
    let tx_payload = TxSigningPayload::authorized(&classic.envelope, &tx_auth).unwrap();
    assert_eq!(bytes_to_hex(tx_payload.as_bytes()), FROZEN_TESTNET_TX);
    drop(classic);

    // Testnet Soroban wrapper construction redacts Debug output, keeps one
    // audit lease, and retains the authorization unchanged in both builds.
    let soroban = checked_testnet::TestnetSorobanFixture::new(
        "r1-soroban-1",
        MainnetConsumer::X402Create,
        false,
        TESTNET_TOKEN,
        TESTNET_NONCE,
    )
    .await;
    let auth = soroban.resolve_intent().await;
    let expected_id = auth.id();
    let expected_issued_at_ms = auth.header.issued_at_ms;
    let expected_expires_at_ms = auth.header.expires_at_ms;
    let expected_authority_expires_at_ms = auth.header.authority.expires_at_ms();
    let expected_chain = auth.header.chain;
    let expected_profile = auth.header.profile.clone();
    let expected_domain = auth.header.domain;
    let expected_consumer = auth.header.consumer;
    let expected_signer = auth.signer_public_key();
    let expected_signer_role = auth.signer_role();
    let expected_bindings_digest = auth.header.bindings_digest;
    let expected_store_path = auth.header.claim.store.path().to_path_buf();
    let expected_nonce = auth.payload.nonce;
    let expected_expiration_ledger = auth.payload.signature_expiration_ledger;
    let expected_ttl_ms = auth.payload.authorization_ttl_ms;
    let expected_auth_debug = format!("{auth:?}");
    let weak = std::sync::Arc::downgrade(auth.header.audit.writer());
    let strong_before = weak.strong_count();
    let store_before = soroban.store_bytes();

    let preimage = soroban.preimage(AuthCredentialsVersion::V2);
    let digest = preimage_hash(&preimage).unwrap();
    let agent_key = soroban.agent.public_key();
    let wrapper: AuthorizedSorobanAuthPayload<Testnet> =
        SorobanAuthPayload::authorized(&preimage, MainnetConsumer::X402Create, &agent_key, auth)
            .unwrap();

    // Construction neither clones the lease nor mutates the durable store.
    assert_eq!(weak.strong_count(), strong_before);
    assert_eq!(soroban.store_bytes(), store_before);

    // Chain-named redacted Debug omits payload, digest, and signer bytes.
    let debug = format!("{wrapper:?}");
    assert_eq!(
        debug,
        format!("TestnetSorobanAuthPayload {{ authorization: {expected_auth_debug}, .. }}")
    );
    assert!(debug.starts_with(
        "TestnetSorobanAuthPayload { authorization: TestnetSorobanIntentAuthorization { "
    ));
    assert!(!debug.contains("MainnetSorobanAuthPayload"));
    assert!(!debug.contains(&bytes_to_hex(&digest)));
    assert!(!debug.contains(&format!("{digest:?}")));
    assert!(!debug.contains(&bytes_to_hex(&agent_key)));
    assert!(!debug.contains(&format!("{agent_key:?}")));

    // The test accessor returns the same retained authorization with its
    // original issue time, expiry, and bound facts unchanged.
    let returned = wrapper.into_authorization_for_test();
    assert_eq!(returned.id(), expected_id);
    assert_eq!(returned.header.issued_at_ms, expected_issued_at_ms);
    assert_eq!(returned.header.expires_at_ms, expected_expires_at_ms);
    assert_eq!(returned.expires_at_ms(), expected_expires_at_ms);
    assert_eq!(
        returned.header.authority.expires_at_ms(),
        expected_authority_expires_at_ms
    );
    assert_eq!(returned.header.chain, expected_chain);
    assert_eq!(returned.header.profile, expected_profile);
    assert_eq!(returned.header.domain, expected_domain);
    assert_eq!(returned.header.consumer, expected_consumer);
    assert_eq!(returned.signer_public_key(), expected_signer);
    assert_eq!(returned.signer_role(), expected_signer_role);
    assert_eq!(returned.header.bindings_digest, expected_bindings_digest);
    assert_eq!(
        returned.header.claim.store.path(),
        expected_store_path.as_path()
    );
    assert_eq!(returned.payload.nonce, expected_nonce);
    assert_eq!(
        returned.payload.signature_expiration_ledger,
        expected_expiration_ledger
    );
    assert_eq!(returned.payload.authorization_ttl_ms, expected_ttl_ms);
    assert_eq!(weak.strong_count(), strong_before);
    drop(returned);
    assert_eq!(weak.strong_count(), strong_before - 1);
    assert_eq!(soroban.store_bytes(), store_before);
    drop(soroban);

    // Direct drop of the wrapper releases its one owned audit lease without
    // claiming or consuming the durable record.
    let soroban_drop = checked_testnet::TestnetSorobanFixture::new(
        "r1-soroban-drop",
        MainnetConsumer::X402Create,
        false,
        TESTNET_TOKEN,
        TESTNET_NONCE,
    )
    .await;
    let auth2 = soroban_drop.resolve_intent().await;
    let weak2 = std::sync::Arc::downgrade(auth2.header.audit.writer());
    let before2 = weak2.strong_count();
    let store_before2 = soroban_drop.store_bytes();
    let wrapper2 = SorobanAuthPayload::authorized(
        &soroban_drop.preimage(AuthCredentialsVersion::V1),
        MainnetConsumer::X402Create,
        &soroban_drop.agent.public_key(),
        auth2,
    )
    .unwrap();
    assert_eq!(weak2.strong_count(), before2);
    drop(wrapper2);
    assert_eq!(weak2.strong_count(), before2 - 1);
    assert_eq!(soroban_drop.store_bytes(), store_before2);
}

/// Raw payload constructors refuse mainnet in exact refusal order while
/// accepting testnet, Futurenet, and custom networks.
#[tokio::test]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn raw_payload_domains_keep_ordered_refusals() {
    use crate::signing::test_doubles::CountingSigner;

    const FUTURENET: &str = "Test SDF Future Network ; October 2022";
    const CUSTOM: &str = "Custom Local Network ; 2026";
    let address = ScAddress::Contract(ContractId(Hash([0x5a; 32])));
    let rule_ids_xdr = [0, 0, 0, 0x10, 0, 0, 0, 1, 0, 0, 0, 0];

    // Raw constructors must never read the authorization clock.
    let _failing_clock = crate::clock::set_clock_error_for_test();

    // Mainnet passphrase refuses first for every envelope kind, including TxV0.
    for envelope in [kat_tx_envelope(), kat_fee_bump_envelope(), tx_v0_envelope()] {
        assert_mainnet_forbidden(
            &TxSigningPayload::for_envelope(&envelope, MAINNET_PASSPHRASE).unwrap_err(),
        );
    }
    for tagged in [
        TransactionSignaturePayloadTaggedTransaction::Tx(kat_inner().tx),
        TransactionSignaturePayloadTaggedTransaction::TxFeeBump(kat_fee_bump()),
    ] {
        assert_mainnet_forbidden(
            &TxSigningPayload::for_tagged(&tagged, MAINNET_PASSPHRASE).unwrap_err(),
        );
    }

    // Non-mainnet compatibility (Testnet, Futurenet, custom) and TxV0 codec refusal.
    for passphrase in [TESTNET_PASSPHRASE, FUTURENET, CUSTOM] {
        assert_codec_failed(
            &TxSigningPayload::for_envelope(&tx_v0_envelope(), passphrase).unwrap_err(),
        );
        let tx = TxSigningPayload::for_envelope(&kat_tx_envelope(), passphrase).unwrap();
        let tagged_tx = TxSigningPayload::for_tagged(
            &TransactionSignaturePayloadTaggedTransaction::Tx(kat_inner().tx),
            passphrase,
        )
        .unwrap();
        assert_eq!(tx, tagged_tx);
        let fb = TxSigningPayload::for_envelope(&kat_fee_bump_envelope(), passphrase).unwrap();
        let tagged_fb = TxSigningPayload::for_tagged(
            &TransactionSignaturePayloadTaggedTransaction::TxFeeBump(kat_fee_bump()),
            passphrase,
        )
        .unwrap();
        assert_eq!(fb, tagged_fb);
        assert_ne!(tx.as_bytes(), fb.as_bytes());
        // Unbound raw payloads require neither signer key lookup nor clock read.
        let signer = CountingSigner::new(TESTNET_OTHER_SEED);
        tx.check_mainnet_binding(&signer).await.unwrap();
        tx.check_mainnet_interval().unwrap();
        assert_eq!(signer.public_key_calls(), 0);
        assert_eq!(signer.sign_calls(), 0);
    }

    // Type-first rule for raw Soroban and smart-account digest: ContractId
    // refuses with XdrCodecFailed even when its network_id is Mainnet's.
    for passphrase in [MAINNET_PASSPHRASE, TESTNET_PASSPHRASE, FUTURENET, CUSTOM] {
        let invalid = contract_id_preimage(passphrase);
        assert_codec_failed(&SorobanAuthPayload::from_preimage(&invalid).unwrap_err());
        assert_codec_failed(&SmartAccountAuthDigest::new(&invalid, &rule_ids_xdr).unwrap_err());
    }

    // Supported V1 and V2 Mainnet preimages refuse with MainnetWriteForbidden.
    for version in [AuthCredentialsVersion::V1, AuthCredentialsVersion::V2] {
        let mainnet_pre = soroban_preimage(version, MAINNET_PASSPHRASE, &address);
        assert_mainnet_forbidden(&SorobanAuthPayload::from_preimage(&mainnet_pre).unwrap_err());
        assert_mainnet_forbidden(
            &SmartAccountAuthDigest::new(&mainnet_pre, &rule_ids_xdr).unwrap_err(),
        );
        for passphrase in [TESTNET_PASSPHRASE, FUTURENET, CUSTOM] {
            let pre = soroban_preimage(version, passphrase, &address);
            let soroban = SorobanAuthPayload::from_preimage(&pre).unwrap();
            let digest = SmartAccountAuthDigest::new(&pre, &rule_ids_xdr).unwrap();
            assert_ne!(soroban.as_bytes(), digest.as_bytes());
            let signer = CountingSigner::new(TESTNET_OTHER_SEED);
            soroban.check_mainnet_binding(&signer).await.unwrap();
            assert_eq!(signer.public_key_calls(), 0);
            assert_eq!(signer.sign_calls(), 0);
        }
    }
}

/// Authorized transaction payload construction hashes under `C::CHAIN`,
/// retains signer and interval metadata, enforces refusal order, and
/// avoids clock, signer, and store effects.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn checked_transaction_payload_uses_capability_chain() {
    use crate::policy_state::DomainBinding;
    use crate::signing::test_doubles::CountingSigner;

    let classic = checked_testnet::TestnetClassicFixture::new("r3-ordinary").await;
    let ordinary = classic.resolve_ordinary().await;
    let canonical_fixture = checked_testnet::TestnetClassicFixture::new("r3-canonical").await;
    let canonical = canonical_fixture
        .resolve_canonical("r3-canonical-biz")
        .await;

    for (label, fixture, auth) in [
        ("ordinary", &classic, &ordinary),
        ("canonical", &canonical_fixture, &canonical),
    ] {
        let store_before = fixture.store_bytes();
        // Construction must not read the clock.
        let failing = crate::clock::set_clock_error_for_test();
        let payload = TxSigningPayload::authorized(&fixture.envelope, auth).unwrap();
        drop(failing);

        assert_eq!(
            bytes_to_hex(payload.as_bytes()),
            FROZEN_TESTNET_TX,
            "{label}: payload uses Testnet passphrase"
        );
        let mainnet_hash = envelope_hash(&fixture.envelope, MAINNET_PASSPHRASE).unwrap();
        assert_ne!(
            payload.as_bytes(),
            &mainnet_hash,
            "{label}: not Mainnet hash"
        );
        assert_eq!(
            payload.binding,
            Some(AuthorizedBinding {
                signer: auth.signer_public_key(),
                issued_at_ms: auth.issued_at_ms(),
                expires_at_ms: auth.expires_at_ms(),
            }),
            "{label}: retained binding metadata"
        );
        assert_eq!(
            fixture.store_bytes(),
            store_before,
            "{label}: no store mutation"
        );

        // Verify retained signer binding and interval enforcement.
        let good_signer = CountingSigner::new(TESTNET_SIGNER_SEED);
        let bad_signer = CountingSigner::new(TESTNET_OTHER_SEED);
        payload.check_mainnet_binding(&good_signer).await.unwrap();
        assert_eq!(good_signer.public_key_calls(), 1);
        assert_eq!(good_signer.sign_calls(), 0);
        let err = payload
            .check_mainnet_binding(&bad_signer)
            .await
            .unwrap_err();
        assert_eq!(err.code(), "network.mainnet_authorization_refused");
        assert_eq!(bad_signer.public_key_calls(), 1);
        assert_eq!(bad_signer.sign_calls(), 0);

        let clock = crate::clock::set_now_ms_for_test(auth.issued_at_ms());
        payload.check_mainnet_interval().unwrap();
        clock.set(auth.expires_at_ms() - 1);
        payload.check_mainnet_interval().unwrap();
        clock.set(auth.issued_at_ms() - 1);
        assert_eq!(
            payload.check_mainnet_interval().unwrap_err().code(),
            "network.mainnet_authorization_refused"
        );
        clock.set(auth.expires_at_ms());
        assert_eq!(
            payload.check_mainnet_interval().unwrap_err().code(),
            "network.mainnet_authorization_refused"
        );
        drop(clock);
    }

    // Fault cases check refusal order under a failing clock to confirm zero
    // clock reads on refusal.
    let _failing = crate::clock::set_clock_error_for_test();
    let store_before = classic.store_bytes();

    // 1. Fee bump paired with corrupted header.chain -> BindingMismatch first.
    let mut bad_chain = ordinary;
    bad_chain.header.chain = Caip2::Mainnet;
    assert!(matches!(
        TxSigningPayload::authorized(&kat_fee_bump_envelope(), &bad_chain),
        Err(AuthorizedPathError::Refused(P::BindingMismatch))
    ));

    // 2. Corrupted header.chain paired with TxV0 -> ChainMismatch before codec.
    assert!(matches!(
        TxSigningPayload::authorized(&tx_v0_envelope(), &bad_chain),
        Err(AuthorizedPathError::Refused(P::ChainMismatch))
    ));

    // 3. Corrupted header.chain paired with Mainnet-hash substitution -> ChainMismatch
    // (cannot hash under stored untrusted chain).
    let mainnet_hash = envelope_hash(&classic.envelope, MAINNET_PASSPHRASE).unwrap();
    let mut corrupt_chain_mainnet_hash = canonical;
    corrupt_chain_mainnet_hash.header.chain = Caip2::Mainnet;
    if let DomainBinding::Transaction { tx_hash, .. } =
        &mut corrupt_chain_mainnet_hash.payload.binding
    {
        *tx_hash = mainnet_hash;
    }
    assert!(matches!(
        TxSigningPayload::authorized(&classic.envelope, &corrupt_chain_mainnet_hash),
        Err(AuthorizedPathError::Refused(P::ChainMismatch))
    ));

    // Restore header.chain to Testnet: Testnet authority + Mainnet hash -> TxHash.
    corrupt_chain_mainnet_hash.header.chain = Caip2::Testnet;
    assert!(matches!(
        TxSigningPayload::authorized(&classic.envelope, &corrupt_chain_mainnet_hash),
        Err(AuthorizedPathError::Refused(P::TxHash))
    ));

    // 4. Valid chain + TxV0 -> Wallet(XdrCodecFailed).
    assert!(matches!(
        TxSigningPayload::authorized(&tx_v0_envelope(), &corrupt_chain_mainnet_hash),
        Err(AuthorizedPathError::Wallet(WalletError::Protocol(
            ProtocolError::XdrCodecFailed { .. }
        )))
    ));

    // 5. Valid chain + changed transaction body -> TxHash.
    let mut other_body = classic.envelope.clone();
    if let TransactionEnvelope::Tx(ref mut v1) = other_body {
        v1.tx.fee += 1;
    }
    bad_chain.header.chain = Caip2::Testnet;
    assert!(matches!(
        TxSigningPayload::authorized(&other_body, &bad_chain),
        Err(AuthorizedPathError::Refused(P::TxHash))
    ));

    // 6. Valid chain + non-Transaction DomainBinding -> BindingMismatch.
    let mut wrong_binding = bad_chain;
    wrong_binding.payload.binding = DomainBinding::Soroban {
        intent_digest: [0xaa; 32],
    };
    assert!(matches!(
        TxSigningPayload::authorized(&classic.envelope, &wrong_binding),
        Err(AuthorizedPathError::Refused(P::BindingMismatch))
    ));

    assert_eq!(classic.store_bytes(), store_before);
}

/// Authorized Soroban construction checks chain, network, address, signer,
/// clock, and preimage bindings in order, and retains `Some(bound_key)` on
/// the inner payload in both builds.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn checked_soroban_payload_preserves_binding_and_order() {
    use crate::policy_state::DomainBinding;
    use crate::signing::test_doubles::CountingSigner;
    use stellar_xdr::{MuxedEd25519Account, ScVal};

    fn soroban_refusal<C: CheckedChain>(
        result: Result<AuthorizedSorobanAuthPayload<C>, AuthorizedPayloadError>,
    ) -> P {
        match result {
            Err(AuthorizedPayloadError::Refused(MainnetAuthorizationError::Refused(p))) => p,
            other => panic!("expected authorization refusal, got {other:?}"),
        }
    }

    // Check both consumers, both authority kinds, native SAC and non-native
    // token contracts, V1 and V2 credentials, and signed nonces. Authenticated
    // cases mint and consume a real message receipt.
    let combos = [
        (
            "r4-create-policy-token",
            MainnetConsumer::X402Create,
            false,
            TESTNET_TOKEN,
            TESTNET_NONCE,
        ),
        (
            "r4-create-approval-native",
            MainnetConsumer::X402Create,
            true,
            checked_testnet::native_testnet_sac(),
            41,
        ),
        (
            "r4-auth-policy-native",
            MainnetConsumer::X402Authenticated,
            false,
            checked_testnet::native_testnet_sac(),
            TESTNET_NONCE,
        ),
        (
            "r4-auth-approval-token",
            MainnetConsumer::X402Authenticated,
            true,
            TESTNET_TOKEN,
            41,
        ),
    ];

    for (label, consumer, use_approval, contract, nonce) in combos {
        for version in [AuthCredentialsVersion::V1, AuthCredentialsVersion::V2] {
            let case_label = format!("{label}-{version:?}");
            let fx = checked_testnet::TestnetSorobanFixture::new(
                &case_label,
                consumer,
                use_approval,
                contract,
                nonce,
            )
            .await;
            let agent_key = fx.agent.public_key();
            let auth = fx.resolve_intent().await;
            let expected_auth_debug = format!("{auth:?}");
            let store_before = fx.store_bytes();
            let preimage = fx.preimage(version);
            let expected_hash: [u8; 32] =
                Sha256::digest(preimage.to_xdr(Limits::none()).unwrap()).into();
            let wrapper =
                SorobanAuthPayload::authorized(&preimage, consumer, &agent_key, auth).unwrap();

            assert_eq!(*wrapper.payload.as_bytes(), expected_hash, "{case_label}");
            // The inner payload retains `Some(bound_key)` on testnet in both builds.
            assert_eq!(
                wrapper.payload.binding.map(|b| b.signer),
                Some(agent_key),
                "{case_label}"
            );
            // Construction leaves the store unchanged.
            assert_eq!(fx.store_bytes(), store_before, "{case_label}");

            // Redacted Testnet Debug structure.
            let dbg = format!("{wrapper:?}");
            assert_eq!(
                dbg,
                format!("TestnetSorobanAuthPayload {{ authorization: {expected_auth_debug}, .. }}")
            );
            assert!(!dbg.contains(&bytes_to_hex(&expected_hash)));
            assert!(!dbg.contains(&format!("{expected_hash:?}")));
            assert!(!dbg.contains(&bytes_to_hex(&agent_key)));
            assert!(!dbg.contains(&format!("{agent_key:?}")));

            // Post-construction binding checks with separate signer counters.
            let matching_signer = CountingSigner::new(TESTNET_SIGNER_SEED);
            let other_signer = CountingSigner::new(TESTNET_OTHER_SEED);
            wrapper
                .payload
                .check_mainnet_binding(&matching_signer)
                .await
                .unwrap();
            assert_eq!(matching_signer.public_key_calls(), 1);
            assert_eq!(matching_signer.sign_calls(), 0);
            let err = wrapper
                .payload
                .check_mainnet_binding(&other_signer)
                .await
                .unwrap_err();
            assert_eq!(err.code(), "network.mainnet_authorization_refused");
            assert_eq!(other_signer.public_key_calls(), 1);
            assert_eq!(other_signer.sign_calls(), 0);

            // Drop frees memory/lease only, never mutating store exposure.
            drop(wrapper);
            assert_eq!(fx.store_bytes(), store_before, "{case_label} drop");
        }
    }

    // Detailed fault matrix and paired-fault precedence on Testnet.
    let fx = checked_testnet::TestnetSorobanFixture::new(
        "r4-faults",
        MainnetConsumer::X402Create,
        false,
        TESTNET_TOKEN,
        TESTNET_NONCE,
    )
    .await;
    let agent_key = fx.agent.public_key();
    let other_key = checked_testnet::other_pubkey();
    let agent_addr = checked_testnet::account_of(agent_key);
    let other_addr = checked_testnet::account_of(other_key);
    let contract_addr = ScAddress::Contract(ContractId(Hash([0x5a; 32])));
    let muxed_addr = ScAddress::MuxedAccount(MuxedEd25519Account {
        id: 7,
        ed25519: Uint256(agent_key),
    });
    let testnet_net = network_id(TESTNET_PASSPHRASE);
    let mainnet_net = network_id(MAINNET_PASSPHRASE);
    let unknown_net = network_id("Standalone Network ; February 2017");

    // 1. Unsupported preimage type precedes chain, address, key, and clock.
    for passphrase in [TESTNET_PASSPHRASE, MAINNET_PASSPHRASE] {
        let mut auth = fx.resolve_intent().await;
        let id = auth.id();
        let before = fx.store_bytes();
        auth.header.chain = Caip2::Mainnet;
        let failing = crate::clock::set_clock_error_for_test();
        assert_eq!(
            soroban_refusal(SorobanAuthPayload::authorized(
                &contract_id_preimage(passphrase),
                MainnetConsumer::X402Create,
                &other_key,
                auth,
            )),
            P::BindingMismatch
        );
        drop(failing);
        assert_eq!(fx.store_bytes(), before);
        fx.invalidate_unused(id);
    }

    // 2. Foreign or unknown network precedes address, key, and clock (ChainMismatch on Testnet).
    for version in [AuthCredentialsVersion::V1, AuthCredentialsVersion::V2] {
        for bad_net in [mainnet_net, unknown_net] {
            let auth = fx.resolve_intent().await;
            let id = auth.id();
            let before = fx.store_bytes();
            let pre = build_auth_preimage(
                version,
                bad_net,
                TESTNET_NONCE,
                TESTNET_EXPIRATION_LEDGER,
                &other_addr,
                fx.root.clone(),
            );
            let failing = crate::clock::set_clock_error_for_test();
            assert_eq!(
                soroban_refusal(SorobanAuthPayload::authorized(
                    &pre,
                    MainnetConsumer::X402Create,
                    &other_key,
                    auth,
                )),
                P::ChainMismatch,
                "foreign/unknown network {version:?} precedes bad address/key/clock"
            );
            drop(failing);
            assert_eq!(fx.store_bytes(), before);
            fx.invalidate_unused(id);
        }
    }

    // 3. Corrupted stored header.chain precedes address, key, and clock.
    for version in [AuthCredentialsVersion::V1, AuthCredentialsVersion::V2] {
        let mut auth = fx.resolve_intent().await;
        let id = auth.id();
        let before = fx.store_bytes();
        auth.header.chain = Caip2::Mainnet;
        let pre = build_auth_preimage(
            version,
            testnet_net,
            TESTNET_NONCE,
            TESTNET_EXPIRATION_LEDGER,
            &other_addr,
            fx.root.clone(),
        );
        let failing = crate::clock::set_clock_error_for_test();
        assert_eq!(
            soroban_refusal(SorobanAuthPayload::authorized(
                &pre,
                MainnetConsumer::X402Create,
                &other_key,
                auth,
            )),
            P::ChainMismatch,
            "corrupted header.chain {version:?} precedes bad address/key/clock"
        );
        drop(failing);
        assert_eq!(fx.store_bytes(), before);
        fx.invalidate_unused(id);
    }

    // 4. With valid network and chain, type-10 foreign addresses (G, C, muxed)
    // refuse with PreimageAddress before bad expected_signer and failing clock;
    // type 9 remains address-free and succeeds.
    for bad_addr in [&other_addr, &contract_addr, &muxed_addr] {
        let auth = fx.resolve_intent().await;
        let id = auth.id();
        let before = fx.store_bytes();
        let pre_v2 = build_auth_preimage(
            AuthCredentialsVersion::V2,
            testnet_net,
            TESTNET_NONCE,
            TESTNET_EXPIRATION_LEDGER,
            bad_addr,
            fx.root.clone(),
        );
        let failing = crate::clock::set_clock_error_for_test();
        assert_eq!(
            soroban_refusal(SorobanAuthPayload::authorized(
                &pre_v2,
                MainnetConsumer::X402Create,
                &other_key,
                auth,
            )),
            P::PreimageAddress
        );
        drop(failing);
        assert_eq!(fx.store_bytes(), before);
        fx.invalidate_unused(id);

        let auth_v1 = fx.resolve_intent().await;
        let id_v1 = auth_v1.id();
        let pre_v1 = build_auth_preimage(
            AuthCredentialsVersion::V1,
            testnet_net,
            TESTNET_NONCE,
            TESTNET_EXPIRATION_LEDGER,
            bad_addr,
            fx.root.clone(),
        );
        let ok_v1 = SorobanAuthPayload::authorized(
            &pre_v1,
            MainnetConsumer::X402Create,
            &agent_key,
            auth_v1,
        )
        .unwrap();
        drop(ok_v1);
        fx.invalidate_unused(id_v1);
    }

    // 5. With valid network, chain, and address, wrong expected_signer precedes failing clock.
    for version in [AuthCredentialsVersion::V1, AuthCredentialsVersion::V2] {
        let auth = fx.resolve_intent().await;
        let id = auth.id();
        let pre = fx.preimage(version);
        let failing = crate::clock::set_clock_error_for_test();
        assert_eq!(
            soroban_refusal(SorobanAuthPayload::authorized(
                &pre,
                MainnetConsumer::X402Create,
                &other_key,
                auth,
            )),
            P::SignerKeyMismatch
        );
        drop(failing);
        fx.invalidate_unused(id);
    }

    // 6. With valid network, chain, address, and expected_signer, failing clock
    // reports wallet.clock_error before delegated checker (even with wrong consumer/nonce).
    for version in [AuthCredentialsVersion::V1, AuthCredentialsVersion::V2] {
        let auth = fx.resolve_intent().await;
        let id = auth.id();
        let wrong_nonce = build_auth_preimage(
            version,
            testnet_net,
            TESTNET_NONCE + 99,
            TESTNET_EXPIRATION_LEDGER,
            &agent_addr,
            fx.root.clone(),
        );
        let failing = crate::clock::set_clock_error_for_test();
        match SorobanAuthPayload::authorized(
            &wrong_nonce,
            MainnetConsumer::X402Authenticated,
            &agent_key,
            auth,
        ) {
            Err(AuthorizedPayloadError::Wallet(error)) => {
                assert_eq!(error.code(), "wallet.clock_error");
            }
            other => panic!("expected wallet.clock_error, got {other:?}"),
        }
        drop(failing);
        fx.invalidate_unused(id);
    }

    // 7. Delegated checker checks: consumer, lifetime ceiling, issue/expiry times,
    // approval decision time, non-Soroban binding, invocation/subtree, nonce,
    // shorter/longer expiration ledger.
    let auth_consumer = fx.resolve_intent().await;
    let id = auth_consumer.id();
    assert_eq!(
        soroban_refusal(SorobanAuthPayload::authorized(
            &fx.preimage(AuthCredentialsVersion::V2),
            MainnetConsumer::X402Authenticated,
            &agent_key,
            auth_consumer,
        )),
        P::ConsumerMismatch
    );
    fx.invalidate_unused(id);

    let mut auth_ceiling = fx.resolve_intent().await;
    let id = auth_ceiling.id();
    auth_ceiling.header.expires_at_ms = u64::MAX;
    assert_eq!(
        soroban_refusal(SorobanAuthPayload::authorized(
            &fx.preimage(AuthCredentialsVersion::V2),
            MainnetConsumer::X402Create,
            &agent_key,
            auth_ceiling,
        )),
        P::LifetimeInvalid
    );
    fx.invalidate_unused(id);

    let auth_early = fx.resolve_intent().await;
    let id_early = auth_early.id();
    let issued_at = auth_early.header.issued_at_ms;
    let expires_at = auth_early.header.expires_at_ms;
    fx.clock.set(issued_at - 1);
    assert_eq!(
        soroban_refusal(SorobanAuthPayload::authorized(
            &fx.preimage(AuthCredentialsVersion::V2),
            MainnetConsumer::X402Create,
            &agent_key,
            auth_early,
        )),
        P::NotYetValid
    );
    fx.clock.set(fx.now);
    fx.invalidate_unused(id_early);

    let auth_expired = fx.resolve_intent().await;
    let id_expired = auth_expired.id();
    fx.clock.set(expires_at);
    assert_eq!(
        soroban_refusal(SorobanAuthPayload::authorized(
            &fx.preimage(AuthCredentialsVersion::V2),
            MainnetConsumer::X402Create,
            &agent_key,
            auth_expired,
        )),
        P::Expired
    );
    fx.clock.set(fx.now);
    fx.invalidate_unused(id_expired);

    let mut auth_wrong_binding = fx.resolve_intent().await;
    let id_wb = auth_wrong_binding.id();
    auth_wrong_binding.payload.binding = DomainBinding::X402Submit {
        final_envelope_sha256: [0; 32],
        root_invocation_digest: [0; 32],
    };
    assert_eq!(
        soroban_refusal(SorobanAuthPayload::authorized(
            &fx.preimage(AuthCredentialsVersion::V2),
            MainnetConsumer::X402Create,
            &agent_key,
            auth_wrong_binding,
        )),
        P::BindingMismatch
    );
    fx.invalidate_unused(id_wb);

    for version in [AuthCredentialsVersion::V1, AuthCredentialsVersion::V2] {
        // Changed function name
        let mut changed_fn = fx.root.clone();
        if let SorobanAuthorizedFunction::ContractFn(ref mut f) = changed_fn.function {
            f.function_name = "transfer_from".try_into().unwrap();
        }
        let auth = fx.resolve_intent().await;
        let id = auth.id();
        assert_eq!(
            soroban_refusal(SorobanAuthPayload::authorized(
                &build_auth_preimage(
                    version,
                    testnet_net,
                    TESTNET_NONCE,
                    TESTNET_EXPIRATION_LEDGER,
                    &agent_addr,
                    changed_fn,
                ),
                MainnetConsumer::X402Create,
                &agent_key,
                auth,
            )),
            P::IntentDigest
        );
        fx.invalidate_unused(id);

        // Added sub-invocation subtree
        let mut with_sub = fx.root.clone();
        with_sub.sub_invocations = vec![invocation("approve")].try_into().unwrap();
        let auth = fx.resolve_intent().await;
        let id = auth.id();
        assert_eq!(
            soroban_refusal(SorobanAuthPayload::authorized(
                &build_auth_preimage(
                    version,
                    testnet_net,
                    TESTNET_NONCE,
                    TESTNET_EXPIRATION_LEDGER,
                    &agent_addr,
                    with_sub,
                ),
                MainnetConsumer::X402Create,
                &agent_key,
                auth,
            )),
            P::IntentDigest
        );
        fx.invalidate_unused(id);

        // Changed argument
        let mut changed_arg = fx.root.clone();
        if let SorobanAuthorizedFunction::ContractFn(ref mut f) = changed_arg.function {
            let mut args = f.args.to_vec();
            args[2] = ScVal::I128(stellar_xdr::Int128Parts { hi: 0, lo: 11 });
            f.args = args.try_into().unwrap();
        }
        let auth = fx.resolve_intent().await;
        let id = auth.id();
        assert_eq!(
            soroban_refusal(SorobanAuthPayload::authorized(
                &build_auth_preimage(
                    version,
                    testnet_net,
                    TESTNET_NONCE,
                    TESTNET_EXPIRATION_LEDGER,
                    &agent_addr,
                    changed_arg,
                ),
                MainnetConsumer::X402Create,
                &agent_key,
                auth,
            )),
            P::IntentDigest
        );
        fx.invalidate_unused(id);

        // Changed nonce (including flipped sign from negative nonce)
        for bad_nonce in [TESTNET_NONCE + 1, -TESTNET_NONCE] {
            let auth = fx.resolve_intent().await;
            let id = auth.id();
            assert_eq!(
                soroban_refusal(SorobanAuthPayload::authorized(
                    &build_auth_preimage(
                        version,
                        testnet_net,
                        bad_nonce,
                        TESTNET_EXPIRATION_LEDGER,
                        &agent_addr,
                        fx.root.clone(),
                    ),
                    MainnetConsumer::X402Create,
                    &agent_key,
                    auth,
                )),
                P::EntryNonce
            );
            fx.invalidate_unused(id);
        }
        // Shorter and longer expiration ledger
        for bad_exp in [TESTNET_EXPIRATION_LEDGER - 1, TESTNET_EXPIRATION_LEDGER + 1] {
            let auth = fx.resolve_intent().await;
            let id = auth.id();
            assert_eq!(
                soroban_refusal(SorobanAuthPayload::authorized(
                    &build_auth_preimage(
                        version,
                        testnet_net,
                        TESTNET_NONCE,
                        bad_exp,
                        &agent_addr,
                        fx.root.clone(),
                    ),
                    MainnetConsumer::X402Create,
                    &agent_key,
                    auth,
                )),
                P::EntryExpiration
            );
            fx.invalidate_unused(id);
        }
    }

    // Standalone checker order control: preimage network != expected -> ChainMismatch
    // before address/consumer/lifetime; unknown agreed network -> ChainMismatch.
    let auth_standalone = fx.resolve_intent().await;
    let foreign_bad_addr = build_auth_preimage(
        AuthCredentialsVersion::V2,
        mainnet_net,
        TESTNET_NONCE + 1,
        TESTNET_EXPIRATION_LEDGER,
        &other_addr,
        fx.root.clone(),
    );
    assert_eq!(
        check_preimage_against_authorization(
            &auth_standalone,
            MainnetConsumer::X402Authenticated,
            &foreign_bad_addr,
            &testnet_net,
            fx.now,
        ),
        Err(MainnetAuthorizationError::Refused(P::ChainMismatch))
    );
    let unknown_pre = build_auth_preimage(
        AuthCredentialsVersion::V2,
        unknown_net,
        TESTNET_NONCE,
        TESTNET_EXPIRATION_LEDGER,
        &agent_addr,
        fx.root.clone(),
    );
    assert_eq!(
        check_preimage_against_authorization(
            &auth_standalone,
            MainnetConsumer::X402Create,
            &unknown_pre,
            &unknown_net,
            fx.now,
        ),
        Err(MainnetAuthorizationError::Refused(P::ChainMismatch))
    );
    drop(auth_standalone);
    drop(fx);

    // Approval decision-time floor: even with wall clock strictly inside
    // [issued_at, expires_at), an approval whose persistent consent-evidence
    // floor reaches its expiry refuses Expired.
    let fx_dec = checked_testnet::TestnetSorobanFixture::new(
        "r4-approval-decision-time",
        MainnetConsumer::X402Create,
        true,
        TESTNET_TOKEN,
        TESTNET_NONCE,
    )
    .await;
    let auth_decision_expired = fx_dec.resolve_intent().await;
    let _enforce_evidence = crate::policy_state::approvals::ConsentEvidenceEnforcementGuard::new(
        fx_dec.f.name(),
        stellar_agent_core::approval::witness::ApprovedKind::X402Payment,
    );
    let floor_expiry = auth_decision_expired.expires_at_ms();
    auth_decision_expired
        .header
        .audit
        .writer()
        .lock()
        .unwrap()
        .initialize_consent_evidence()
        .unwrap();
    crate::policy_state::approvals::consent_evidence_outbox(
        fx_dec.f.profile(),
        fx_dec.f.name(),
        stellar_agent_core::audit_log::BindingCheck::Enforce,
    )
    .unwrap()
    .advance_evidence_floor(floor_expiry)
    .unwrap();
    // Wall clock remains strictly before expires_at_ms; the evidence floor forces Expired.
    assert!(fx_dec.now < floor_expiry);
    assert_eq!(
        soroban_refusal(SorobanAuthPayload::authorized(
            &fx_dec.preimage(AuthCredentialsVersion::V2),
            MainnetConsumer::X402Create,
            &fx_dec.agent.public_key(),
            auth_decision_expired,
        )),
        P::Expired
    );
}

/// Every signed payload kind produces exact fixed bytes verified against
/// literal vectors and signatures, including checked testnet transfers.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn all_signed_payload_kinds_keep_fixed_bytes() {
    use ed25519_dalek::{Signature as DalekSignature, VerifyingKey};
    use stellar_xdr::{DecoratedSignature, ReadXdr as _, Signature, SignatureHint};

    fn decode_hex32(hex: &str) -> [u8; 32] {
        stellar_agent_core::hex::decode_hex32(hex).unwrap()
    }

    let key = crate::signing::SoftwareSigningKey::new_from_bytes([0x42; 32]);
    let verifying = VerifyingKey::from_bytes(&key.public_key().await.unwrap().0).unwrap();

    // 1. SEP-23 Tx/V1 literal vector, tagged equality, outer-signature independence,
    // local transaction hash agreement, and signature verification against literal bytes.
    let tx = TxSigningPayload::for_envelope(&kat_tx_envelope(), TESTNET_PASSPHRASE).unwrap();
    assert_eq!(bytes_to_hex(tx.as_bytes()), KAT_TX);
    assert_eq!(
        TxSigningPayload::for_tagged(
            &TransactionSignaturePayloadTaggedTransaction::Tx(kat_inner().tx),
            TESTNET_PASSPHRASE,
        )
        .unwrap(),
        tx
    );
    assert_eq!(
        crate::submit::compute_local_tx_hash_hex(&kat_tx_envelope(), TESTNET_PASSPHRASE).unwrap(),
        KAT_TX
    );
    let mut signed_v1 = kat_tx_envelope();
    if let TransactionEnvelope::Tx(ref mut v1) = signed_v1 {
        v1.signatures = vec![DecoratedSignature {
            hint: SignatureHint([1, 2, 3, 4]),
            signature: Signature(vec![0xaa; 64].try_into().unwrap()),
        }]
        .try_into()
        .unwrap();
    }
    assert_eq!(
        bytes_to_hex(
            TxSigningPayload::for_envelope(&signed_v1, TESTNET_PASSPHRASE)
                .unwrap()
                .as_bytes()
        ),
        KAT_TX,
        "V1 outer signatures do not alter SEP-23 hash"
    );
    let tx_sig = key.sign_tx_payload(&tx).await.unwrap();
    verifying
        .verify_strict(&decode_hex32(KAT_TX), &DalekSignature::from_bytes(&tx_sig))
        .unwrap();

    // 2. SEP-23 TxFeeBump literal vector, outer-signature independence,
    // inner-signature sensitivity, and signature verification against literal bytes.
    let fb = TxSigningPayload::for_envelope(&kat_fee_bump_envelope(), TESTNET_PASSPHRASE).unwrap();
    assert_eq!(bytes_to_hex(fb.as_bytes()), KAT_FEE_BUMP);
    assert_eq!(
        TxSigningPayload::for_tagged(
            &TransactionSignaturePayloadTaggedTransaction::TxFeeBump(kat_fee_bump()),
            TESTNET_PASSPHRASE,
        )
        .unwrap(),
        fb
    );
    assert_eq!(
        crate::submit::compute_local_tx_hash_hex(&kat_fee_bump_envelope(), TESTNET_PASSPHRASE)
            .unwrap(),
        KAT_FEE_BUMP
    );
    let mut fb_outer_signed = kat_fee_bump_envelope();
    if let TransactionEnvelope::TxFeeBump(ref mut env) = fb_outer_signed {
        env.signatures = vec![DecoratedSignature {
            hint: SignatureHint([5, 6, 7, 8]),
            signature: Signature(vec![0xbb; 64].try_into().unwrap()),
        }]
        .try_into()
        .unwrap();
    }
    assert_eq!(
        bytes_to_hex(
            TxSigningPayload::for_envelope(&fb_outer_signed, TESTNET_PASSPHRASE)
                .unwrap()
                .as_bytes()
        ),
        KAT_FEE_BUMP,
        "fee-bump outer signatures do not alter outer hash"
    );
    let mut fb_inner_signed = kat_fee_bump_envelope();
    if let TransactionEnvelope::TxFeeBump(ref mut env) = fb_inner_signed {
        let FeeBumpTransactionInnerTx::Tx(ref mut inner) = env.tx.inner_tx;
        inner.signatures = vec![DecoratedSignature {
            hint: SignatureHint([9, 10, 11, 12]),
            signature: Signature(vec![0xcc; 64].try_into().unwrap()),
        }]
        .try_into()
        .unwrap();
    }
    assert_ne!(
        bytes_to_hex(
            TxSigningPayload::for_envelope(&fb_inner_signed, TESTNET_PASSPHRASE)
                .unwrap()
                .as_bytes()
        ),
        KAT_FEE_BUMP,
        "fee-bump inner signatures must change outer hash"
    );
    let fb_sig = key.sign_tx_payload(&fb).await.unwrap();
    verifying
        .verify_strict(
            &decode_hex32(KAT_FEE_BUMP),
            &DalekSignature::from_bytes(&fb_sig),
        )
        .unwrap();

    // 3 & 4. SDK pinned Soroban type-9 and type-10 literal vectors, non-equivalence,
    // distinct SmartAccountAuthDigest control, and signature verification.
    let v1_json: serde_json::Value = serde_json::from_str(SDK_PREIMAGE_V1_JSON).unwrap();
    let v2_json: serde_json::Value = serde_json::from_str(SDK_PREIMAGE_V2_JSON).unwrap();
    let sdk_v1 =
        HashIdPreimage::from_xdr_base64(v1_json["preimageXdr"].as_str().unwrap(), Limits::none())
            .unwrap();
    let sdk_v2 =
        HashIdPreimage::from_xdr_base64(v2_json["preimageXdr"].as_str().unwrap(), Limits::none())
            .unwrap();
    let soroban_v1 = SorobanAuthPayload::from_preimage(&sdk_v1).unwrap();
    let soroban_v2 = SorobanAuthPayload::from_preimage(&sdk_v2).unwrap();
    assert_eq!(bytes_to_hex(soroban_v1.as_bytes()), KAT_SOROBAN_V1);
    assert_eq!(bytes_to_hex(soroban_v2.as_bytes()), KAT_SOROBAN_V2);
    assert_ne!(soroban_v1.as_bytes(), soroban_v2.as_bytes());
    assert_eq!(
        bytes_to_hex(&auth_signature_payload(&sdk_v1).unwrap()),
        KAT_SOROBAN_V1
    );
    assert_eq!(
        bytes_to_hex(&auth_signature_payload(&sdk_v2).unwrap()),
        KAT_SOROBAN_V2
    );
    let v1_sig = key
        .sign_soroban_address_auth_payload(&soroban_v1)
        .await
        .unwrap();
    verifying
        .verify_strict(
            &decode_hex32(KAT_SOROBAN_V1),
            &DalekSignature::from_bytes(&v1_sig),
        )
        .unwrap();
    let v2_sig = key
        .sign_soroban_address_auth_payload(&soroban_v2)
        .await
        .unwrap();
    verifying
        .verify_strict(
            &decode_hex32(KAT_SOROBAN_V2),
            &DalekSignature::from_bytes(&v2_sig),
        )
        .unwrap();

    // Distinct smart-account digest domain control against literal V1 bytes.
    let rule_ids_xdr = [0, 0, 0, 0x10, 0, 0, 0, 1, 0, 0, 0, 0];
    let sa_digest = SmartAccountAuthDigest::new(&sdk_v1, &rule_ids_xdr).unwrap();
    assert_ne!(sa_digest.as_bytes(), soroban_v1.as_bytes());
    let expected_sa = stellar_agent_core::smart_account::auth_digest::compute_auth_digest(
        &decode_hex32(KAT_SOROBAN_V1),
        &rule_ids_xdr,
    );
    assert_eq!(sa_digest.as_bytes(), expected_sa.as_bytes());

    // 5. Unchanged SEP-53 literal control and signature verification.
    let msg = MessagePayload::sep53(b"Hello, World!");
    assert_eq!(bytes_to_hex(msg.as_bytes()), KAT_SEP53);
    let msg_sig = key.sign_message(&msg).await.unwrap();
    verifying
        .verify_strict(
            &decode_hex32(KAT_SEP53),
            &DalekSignature::from_bytes(&msg_sig),
        )
        .unwrap();

    // 6. Genuine checked Testnet transfers: raw bytes == authorized bytes == frozen literals.
    let classic = checked_testnet::TestnetClassicFixture::new("r5-classic").await;
    let tx_auth = classic.resolve_ordinary().await;
    let auth_tx = TxSigningPayload::authorized(&classic.envelope, &tx_auth).unwrap();
    let raw_tx = TxSigningPayload::for_envelope(&classic.envelope, TESTNET_PASSPHRASE).unwrap();
    assert_eq!(bytes_to_hex(auth_tx.as_bytes()), FROZEN_TESTNET_TX);
    assert_eq!(auth_tx.as_bytes(), raw_tx.as_bytes());
    drop(classic);

    for (label, version, frozen_hex) in [
        (
            "r5-soroban-v1",
            AuthCredentialsVersion::V1,
            FROZEN_TESTNET_SOROBAN_V1,
        ),
        (
            "r5-soroban-v2",
            AuthCredentialsVersion::V2,
            FROZEN_TESTNET_SOROBAN_V2,
        ),
    ] {
        let soroban = checked_testnet::TestnetSorobanFixture::new(
            label,
            MainnetConsumer::X402Create,
            false,
            TESTNET_TOKEN,
            TESTNET_NONCE,
        )
        .await;
        let agent_key = soroban.agent.public_key();
        let pre = soroban.preimage(version);
        let raw_s = SorobanAuthPayload::from_preimage(&pre).unwrap();
        let auth_s = SorobanAuthPayload::authorized(
            &pre,
            MainnetConsumer::X402Create,
            &agent_key,
            soroban.resolve_intent().await,
        )
        .unwrap();
        assert_eq!(bytes_to_hex(auth_s.payload.as_bytes()), frozen_hex);
        assert_eq!(auth_s.payload.as_bytes(), raw_s.as_bytes());
    }
}

/// Keyring access log installed over the fixture mock store to observe real
/// signing-key reads, entry constructions, and mutations during payload
/// construction.
#[derive(Debug, Default)]
struct KeyringAccessLog {
    builds: std::sync::Mutex<Vec<(String, String)>>,
    reads: std::sync::Mutex<Vec<(String, String)>>,
    mutations: std::sync::Mutex<Vec<(&'static str, String, String)>>,
}

impl KeyringAccessLog {
    fn builds(&self) -> Vec<(String, String)> {
        self.builds.lock().unwrap().clone()
    }

    fn reads(&self) -> Vec<(String, String)> {
        self.reads.lock().unwrap().clone()
    }

    fn mutations(&self) -> Vec<(&'static str, String, String)> {
        self.mutations.lock().unwrap().clone()
    }

    fn touches_for(&self, entry: &stellar_agent_core::profile::schema::KeyringEntryRef) -> usize {
        let build_hits = self
            .builds
            .lock()
            .unwrap()
            .iter()
            .filter(|(service, account)| service == &entry.service && account == &entry.account)
            .count();
        let read_hits = self
            .reads
            .lock()
            .unwrap()
            .iter()
            .filter(|(service, account)| service == &entry.service && account == &entry.account)
            .count();
        build_hits + read_hits
    }
}

struct ObservingKeyringStore {
    inner: std::sync::Arc<keyring_core::CredentialStore>,
    log: std::sync::Arc<KeyringAccessLog>,
}

impl std::fmt::Debug for ObservingKeyringStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ObservingKeyringStore")
            .finish_non_exhaustive()
    }
}

impl keyring_core::api::CredentialStoreApi for ObservingKeyringStore {
    fn vendor(&self) -> String {
        self.inner.vendor()
    }

    fn id(&self) -> String {
        self.inner.id()
    }

    fn build(
        &self,
        service: &str,
        user: &str,
        modifiers: Option<&std::collections::HashMap<&str, &str>>,
    ) -> keyring_core::Result<keyring_core::Entry> {
        self.log
            .builds
            .lock()
            .unwrap()
            .push((service.to_owned(), user.to_owned()));
        let entry = self.inner.build(service, user, modifiers)?;
        Ok(keyring_core::Entry::new_with_credential(
            std::sync::Arc::new(ObservingKeyringCred {
                entry,
                service: service.to_owned(),
                account: user.to_owned(),
                log: std::sync::Arc::clone(&self.log),
            }),
        ))
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

struct ObservingKeyringCred {
    entry: keyring_core::Entry,
    service: String,
    account: String,
    log: std::sync::Arc<KeyringAccessLog>,
}

impl std::fmt::Debug for ObservingKeyringCred {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ObservingKeyringCred")
            .finish_non_exhaustive()
    }
}

impl keyring_core::api::CredentialApi for ObservingKeyringCred {
    fn set_secret(&self, secret: &[u8]) -> keyring_core::Result<()> {
        self.log.mutations.lock().unwrap().push((
            "set",
            self.service.clone(),
            self.account.clone(),
        ));
        self.entry.set_secret(secret)
    }

    fn get_secret(&self) -> keyring_core::Result<Vec<u8>> {
        self.log
            .reads
            .lock()
            .unwrap()
            .push((self.service.clone(), self.account.clone()));
        self.entry.get_secret()
    }

    fn update_attributes(
        &self,
        attributes: &std::collections::HashMap<&str, &str>,
    ) -> keyring_core::Result<()> {
        self.log.mutations.lock().unwrap().push((
            "update_attributes",
            self.service.clone(),
            self.account.clone(),
        ));
        self.entry.update_attributes(attributes)
    }

    fn delete_credential(&self) -> keyring_core::Result<()> {
        self.log.mutations.lock().unwrap().push((
            "delete",
            self.service.clone(),
            self.account.clone(),
        ));
        self.entry.delete_credential()
    }

    fn get_credential(
        &self,
    ) -> keyring_core::Result<Option<std::sync::Arc<keyring_core::api::Credential>>> {
        Ok(None)
    }

    fn get_specifiers(&self) -> Option<(String, String)> {
        self.entry.get_specifiers()
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

fn seed_bound_signer_in_keyring(profile: &stellar_agent_core::profile::schema::Profile) {
    let secret = stellar_strkey::ed25519::PrivateKey(TESTNET_SIGNER_SEED)
        .as_unredacted()
        .to_string()
        .to_string();
    crate::keyring::write_keyring_string(&profile.mcp_signer_default, &secret).unwrap();
}

fn observe_keyring_boundary() -> (
    stellar_agent_test_support::keyring_mock::DefaultStoreGuard,
    std::sync::Arc<KeyringAccessLog>,
) {
    let inner = keyring_core::get_default_store().expect("fixture keyring store installed");
    let log = std::sync::Arc::new(KeyringAccessLog::default());
    let guard = stellar_agent_test_support::keyring_mock::DefaultStoreGuard::install(
        std::sync::Arc::new(ObservingKeyringStore {
            inner,
            log: std::sync::Arc::clone(&log),
        }),
    );
    (guard, log)
}

/// Checks the parsed AST of `payload.rs` so payload constructors and their
/// construction helpers accept no signer handle and invoke no direct signing,
/// key-access, signature-verification, or authority-claim primitives.
fn assert_payload_constructors_have_no_signing_primitives() {
    use std::collections::BTreeSet;
    use syn::visit::{self, Visit};

    const PAYLOAD_SOURCE: &str = include_str!("../payload.rs");

    let constructor_forbidden: &[&str] = &[
        "ed25519_dalek",
        "SigningKey",
        "ExpandedSecretKey",
        "VerifyingKey",
        "Signature",
        "Signer",
        "SoftwareSigningKey",
        "HardwareSigningKey",
        "KeyringSignHandle",
        "keyring",
        "keyring_core",
        "envelope_signing",
        "attach_signature",
        "attach_signature_authorized",
        "authorized_signature",
        "signer_from_keyring",
        "signer_from_env",
        "signer_from_ledger",
        "signer_from_wallet",
        "signer_from_s_strkey",
        "signer_from_s_strkey_sync",
        "sign",
        "try_sign",
        "sign_raw",
        "sign_tx_payload",
        "sign_soroban_address_auth_payload",
        "sign_auth_digest",
        "sign_message",
        "sign_webauthn_assertion",
        "sign_bytes",
        "sign_bytes_checked",
        "public_key",
        "public_key_sync",
        "expose_secret",
        "expose_secret_for_signing",
        "signature_verifies",
        "check_mainnet_binding",
        "claim",
        "into_signed",
    ];

    let module_outside_sign_forbidden: &[&str] = &[
        "ed25519_dalek",
        "SigningKey",
        "ExpandedSecretKey",
        "SoftwareSigningKey",
        "HardwareSigningKey",
        "KeyringSignHandle",
        "keyring",
        "keyring_core",
        "envelope_signing",
        "attach_signature",
        "attach_signature_authorized",
        "authorized_signature",
        "signer_from_keyring",
        "signer_from_env",
        "signer_from_ledger",
        "signer_from_wallet",
        "signer_from_s_strkey",
        "signer_from_s_strkey_sync",
        "sign",
        "try_sign",
        "sign_raw",
        "sign_tx_payload",
        "sign_soroban_address_auth_payload",
        "sign_auth_digest",
        "sign_message",
        "sign_webauthn_assertion",
        "sign_bytes",
        "sign_bytes_checked",
        "expose_secret",
        "expose_secret_for_signing",
        "claim",
        "into_signed",
    ];

    let direct_crypto_forbidden: &[&str] = &["ed25519_dalek", "SigningKey", "ExpandedSecretKey"];

    fn has_cfg_test(attrs: &[syn::Attribute]) -> bool {
        attrs.iter().any(|attr| {
            attr.path().is_ident("cfg")
                && attr
                    .parse_args::<syn::Ident>()
                    .is_ok_and(|ident| ident == "test")
        })
    }

    fn impl_type_name(item_impl: &syn::ItemImpl) -> Option<String> {
        if item_impl.trait_.is_some() {
            return None;
        }
        let syn::Type::Path(type_path) = item_impl.self_ty.as_ref() else {
            return None;
        };
        type_path
            .path
            .segments
            .last()
            .map(|seg| seg.ident.to_string())
    }

    struct ForbiddenScanner<'a> {
        scope: &'a str,
        forbidden: &'a [&'a str],
        hits: Vec<String>,
    }

    impl ForbiddenScanner<'_> {
        fn check_ident(&mut self, ident: &syn::Ident) {
            let name = ident.to_string();
            if self.forbidden.contains(&name.as_str()) {
                let line = ident.span().start().line;
                self.hits
                    .push(format!("{name} (line {line}) in {}", self.scope));
            }
        }

        fn scan_token_stream(&mut self, stream: proc_macro2::TokenStream) {
            for tree in stream {
                match tree {
                    proc_macro2::TokenTree::Ident(ident) => self.check_ident(&ident),
                    proc_macro2::TokenTree::Group(group) => {
                        self.scan_token_stream(group.stream());
                    }
                    proc_macro2::TokenTree::Punct(_) | proc_macro2::TokenTree::Literal(_) => {}
                }
            }
        }
    }

    impl<'ast> Visit<'ast> for ForbiddenScanner<'_> {
        fn visit_path(&mut self, path: &'ast syn::Path) {
            for segment in &path.segments {
                self.check_ident(&segment.ident);
            }
            visit::visit_path(self, path);
        }

        fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
            self.check_ident(&node.method);
            visit::visit_expr_method_call(self, node);
        }

        fn visit_use_name(&mut self, node: &'ast syn::UseName) {
            self.check_ident(&node.ident);
            visit::visit_use_name(self, node);
        }

        fn visit_use_rename(&mut self, node: &'ast syn::UseRename) {
            self.check_ident(&node.ident);
            self.check_ident(&node.rename);
            visit::visit_use_rename(self, node);
        }

        fn visit_use_path(&mut self, node: &'ast syn::UsePath) {
            self.check_ident(&node.ident);
            visit::visit_use_path(self, node);
        }

        fn visit_macro(&mut self, node: &'ast syn::Macro) {
            self.visit_path(&node.path);
            self.scan_token_stream(node.tokens.clone());
        }
    }

    let file = syn::parse_file(PAYLOAD_SOURCE).expect("parse signing/payload.rs");

    let expected_constructors: BTreeSet<&str> = [
        "TxSigningPayload::for_envelope",
        "TxSigningPayload::for_tagged",
        "TxSigningPayload::authorized",
        "SorobanAuthPayload::from_preimage",
        "SorobanAuthPayload::authorized",
        "SmartAccountAuthDigest::new",
        "MessagePayload::sep53",
        "refuse_mainnet_passphrase",
        "refuse_mainnet_preimage",
        "preimage_hash",
        "envelope_hash",
        "tagged_hash",
    ]
    .into_iter()
    .collect();

    let mut checked_constructors = BTreeSet::new();
    let mut violations = Vec::new();

    for item in &file.items {
        match item {
            syn::Item::Impl(item_impl) => {
                if has_cfg_test(&item_impl.attrs) {
                    continue;
                }
                let ty_name = impl_type_name(item_impl);
                let is_authorized_soroban_impl =
                    ty_name.as_deref() == Some("AuthorizedSorobanAuthPayload");
                for impl_item in &item_impl.items {
                    if let syn::ImplItem::Fn(method) = impl_item {
                        if has_cfg_test(&method.attrs) {
                            continue;
                        }
                        let method_name = method.sig.ident.to_string();
                        let full_name = ty_name.as_deref().map(|ty| format!("{ty}::{method_name}"));
                        if let Some(ref name) = full_name
                            && expected_constructors.contains(name.as_str())
                        {
                            checked_constructors.insert(name.clone());
                            let mut scanner = ForbiddenScanner {
                                scope: name,
                                forbidden: constructor_forbidden,
                                hits: Vec::new(),
                            };
                            scanner.visit_impl_item_fn(method);
                            violations.extend(scanner.hits);
                        } else if is_authorized_soroban_impl && method_name == "sign" {
                            let mut scanner = ForbiddenScanner {
                                scope: "AuthorizedSorobanAuthPayload::sign",
                                forbidden: direct_crypto_forbidden,
                                hits: Vec::new(),
                            };
                            scanner.visit_impl_item_fn(method);
                            violations.extend(scanner.hits);
                        } else {
                            let scope = full_name.as_deref().unwrap_or(&method_name);
                            let mut scanner = ForbiddenScanner {
                                scope,
                                forbidden: module_outside_sign_forbidden,
                                hits: Vec::new(),
                            };
                            scanner.visit_impl_item_fn(method);
                            violations.extend(scanner.hits);
                        }
                    }
                }
            }
            syn::Item::Fn(item_fn) => {
                if has_cfg_test(&item_fn.attrs) {
                    continue;
                }
                let fn_name = item_fn.sig.ident.to_string();
                let forbidden = if expected_constructors.contains(fn_name.as_str()) {
                    checked_constructors.insert(fn_name.clone());
                    constructor_forbidden
                } else {
                    module_outside_sign_forbidden
                };
                let mut scanner = ForbiddenScanner {
                    scope: &fn_name,
                    forbidden,
                    hits: Vec::new(),
                };
                scanner.visit_item_fn(item_fn);
                violations.extend(scanner.hits);
            }
            syn::Item::Mod(item_mod) if has_cfg_test(&item_mod.attrs) => {}
            other => {
                let mut scanner = ForbiddenScanner {
                    scope: "payload.rs",
                    forbidden: module_outside_sign_forbidden,
                    hits: Vec::new(),
                };
                scanner.visit_item(other);
                violations.extend(scanner.hits);
            }
        }
    }

    let expected_owned: BTreeSet<String> = expected_constructors
        .into_iter()
        .map(str::to_owned)
        .collect();
    assert_eq!(
        checked_constructors, expected_owned,
        "every payload constructor and construction helper must be checked"
    );
    assert!(
        violations.is_empty(),
        "payload construction must not invoke signing, key-access, or claim primitives: {violations:?}"
    );
}

/// Checked testnet payload construction leaves durable `Open` records
/// unchanged, performs no signing-key keyring access or mutation, and
/// invokes no signing primitives.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn checked_payload_construction_has_no_signing_effects() {
    // Classic Testnet authorized construction: Open record and obligations unchanged,
    // and zero keyring entry builds, reads, or mutations.
    let classic = checked_testnet::TestnetClassicFixture::new("r6-classic").await;
    let tx_auth = classic.resolve_ordinary().await;
    let tx_id = tx_auth.id();
    let tx_store_before = classic.store_bytes().unwrap();
    let open_before = classic
        .store
        .open_authorizations(classic.f.profile(), TESTNET_FIXED_NOW)
        .unwrap();
    assert_eq!(open_before.len(), 1);
    assert_eq!(open_before[0].id, tx_id);

    seed_bound_signer_in_keyring(classic.f.profile());
    let (classic_keyring_guard, classic_keyring_log) = observe_keyring_boundary();
    {
        let failing_clock = crate::clock::set_clock_error_for_test();
        let tx_payload = TxSigningPayload::authorized(&classic.envelope, &tx_auth).unwrap();
        drop(failing_clock);
        assert_eq!(classic.store_bytes().unwrap(), tx_store_before);
        assert_eq!(bytes_to_hex(tx_payload.as_bytes()), FROZEN_TESTNET_TX);
    }
    drop(classic_keyring_guard);
    assert!(
        classic_keyring_log.builds().is_empty(),
        "TxSigningPayload::authorized must not open any keyring entry: {:?}",
        classic_keyring_log.builds()
    );
    assert!(
        classic_keyring_log.reads().is_empty(),
        "TxSigningPayload::authorized must not read any keyring secret: {:?}",
        classic_keyring_log.reads()
    );
    assert!(
        classic_keyring_log.mutations().is_empty(),
        "TxSigningPayload::authorized must not mutate any keyring entry: {:?}",
        classic_keyring_log.mutations()
    );
    assert_eq!(classic.store_bytes().unwrap(), tx_store_before);
    let open_after = classic
        .store
        .open_authorizations(classic.f.profile(), TESTNET_FIXED_NOW)
        .unwrap();
    assert_eq!(open_after.len(), 1);
    assert_eq!(open_after[0].id, tx_id);
    drop(classic);

    // Soroban Testnet authorized construction (V1 and V2) and refusal: Open
    // record and obligations remain unchanged through construction and drop,
    // with zero signing-key keyring access or keyring mutation.
    for (label, version) in [
        ("r6-soroban-v1", AuthCredentialsVersion::V1),
        ("r6-soroban-v2", AuthCredentialsVersion::V2),
    ] {
        let soroban = checked_testnet::TestnetSorobanFixture::new(
            label,
            MainnetConsumer::X402Create,
            true,
            TESTNET_TOKEN,
            TESTNET_NONCE,
        )
        .await;
        let agent_key = soroban.agent.public_key();
        let auth = soroban.resolve_intent().await;
        let id = auth.id();
        let before = soroban.store_bytes();
        let open_before = soroban
            .store
            .open_authorizations(soroban.f.profile(), soroban.now)
            .unwrap();
        assert!(open_before.iter().any(|rec| rec.id == id));

        seed_bound_signer_in_keyring(soroban.f.profile());
        let signer_entry = soroban.f.profile().mcp_signer_default.clone();
        let signer_identity_entry =
            stellar_agent_core::profile::schema::signer_identity_entry_ref(&signer_entry);
        let owner_key_entry =
            stellar_agent_core::profile::schema::KeyringEntryRef::default_owner_key(
                soroban.f.name(),
            );
        let audit_binding_entry =
            stellar_agent_core::profile::schema::KeyringEntryRef::default_audit_binding(
                soroban.f.name(),
            );
        let window_key_entry = soroban.f.profile().policy_window_state_key_id.clone();
        let audit_key_entry = soroban.f.profile().audit_log_hash_chain_key_id.clone();
        let (soroban_keyring_guard, soroban_keyring_log) = observe_keyring_boundary();

        let wrapper = SorobanAuthPayload::authorized(
            &soroban.preimage(version),
            MainnetConsumer::X402Create,
            &agent_key,
            auth,
        )
        .unwrap();
        assert_eq!(soroban.store_bytes(), before);
        drop(wrapper);
        drop(soroban_keyring_guard);

        assert_eq!(
            soroban_keyring_log.touches_for(&signer_entry),
            0,
            "{label}: SorobanAuthPayload::authorized must not access the bound signing key"
        );
        assert_eq!(
            soroban_keyring_log.touches_for(&signer_identity_entry),
            0,
            "{label}: SorobanAuthPayload::authorized must not access signer identity"
        );
        for (service, account) in soroban_keyring_log
            .builds()
            .into_iter()
            .chain(soroban_keyring_log.reads())
        {
            assert!(
                !service.starts_with("stellar-agent-signer-"),
                "{label}: SorobanAuthPayload::authorized accessed a signing-key coordinate: ({service}, {account})"
            );
            let allowed = service == window_key_entry.service
                || service == audit_key_entry.service
                || (service == owner_key_entry.service && account == owner_key_entry.account)
                || (service == audit_binding_entry.service
                    && account == audit_binding_entry.account);
            assert!(
                allowed,
                "{label}: unexpected keyring access during construction: ({service}, {account})"
            );
        }
        assert!(
            soroban_keyring_log.mutations().is_empty(),
            "{label}: SorobanAuthPayload::authorized must not mutate any keyring entry: {:?}",
            soroban_keyring_log.mutations()
        );
        assert_eq!(soroban.store_bytes(), before);
        let open_after = soroban
            .store
            .open_authorizations(soroban.f.profile(), soroban.now)
            .unwrap();
        assert!(open_after.iter().any(|rec| rec.id == id));
        let wire = soroban.store_json();
        assert!(
            wire["authorizations"]
                .as_array()
                .unwrap()
                .iter()
                .all(|row| row["state"] == "open")
        );
    }

    // Refused construction drops the authorization without mutating store state
    // or opening any keyring entry.
    let soroban_refused = checked_testnet::TestnetSorobanFixture::new(
        "r6-soroban-refused",
        MainnetConsumer::X402Create,
        true,
        TESTNET_TOKEN,
        TESTNET_NONCE,
    )
    .await;
    let agent_key = soroban_refused.agent.public_key();
    let auth_refused = soroban_refused.resolve_intent().await;
    let refused_id = auth_refused.id();
    let before_refusal = soroban_refused.store_bytes();
    let bad_preimage = build_auth_preimage(
        AuthCredentialsVersion::V2,
        network_id(MAINNET_PASSPHRASE),
        TESTNET_NONCE,
        TESTNET_EXPIRATION_LEDGER,
        &checked_testnet::account_of(agent_key),
        soroban_refused.root.clone(),
    );
    seed_bound_signer_in_keyring(soroban_refused.f.profile());
    let (refused_keyring_guard, refused_keyring_log) = observe_keyring_boundary();
    assert!(
        SorobanAuthPayload::authorized(
            &bad_preimage,
            MainnetConsumer::X402Create,
            &agent_key,
            auth_refused,
        )
        .is_err()
    );
    drop(refused_keyring_guard);
    assert!(
        refused_keyring_log.builds().is_empty(),
        "refused construction must not open any keyring entry: {:?}",
        refused_keyring_log.builds()
    );
    assert!(
        refused_keyring_log.reads().is_empty(),
        "refused construction must not read any keyring secret: {:?}",
        refused_keyring_log.reads()
    );
    assert!(
        refused_keyring_log.mutations().is_empty(),
        "refused construction must not mutate any keyring entry: {:?}",
        refused_keyring_log.mutations()
    );
    assert_eq!(soroban_refused.store_bytes(), before_refusal);
    assert!(
        soroban_refused
            .store
            .open_authorizations(soroban_refused.f.profile(), soroban_refused.now)
            .unwrap()
            .iter()
            .any(|rec| rec.id == refused_id)
    );
    let wire = soroban_refused.store_json();
    assert!(
        wire["authorizations"]
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row["state"] == "open")
    );

    // Reject any direct signing, key-access, verification, or claim primitive
    // inside payload constructors and construction helpers.
    assert_payload_constructors_have_no_signing_primitives();
}

/// Checked payload construction preserves authority refusal order,
/// message-receipt continuation, claim-store ownership (`StoreMismatch`),
/// and the protected-testnet runtime write latch.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn payload_migration_preserves_predecessor_authority() {
    use crate::mainnet::resolve::{
        MessageSignRequest, SorobanIntent, SorobanIntentRequest, consume_message_sign,
        consume_soroban_intent, resolve_message_sign, resolve_soroban_intent, resolve_tx_sign,
    };
    use crate::policy_state::PersistedWindowStore;
    use std::time::Duration;
    use stellar_agent_core::error::ValidationError;
    use stellar_agent_core::profile::protections::runtime_write_latch;

    // 1. Classic producer refuses expired authority before any typed payload exists.
    let classic = checked_testnet::TestnetClassicFixture::new("r7-classic").await;
    let classic_before = classic.store_bytes();
    classic.clock.set(TESTNET_FIXED_NOW + 600_000);
    let expired_auth = classic.authority();
    let res = resolve_tx_sign(classic.request(&expired_auth, None)).await;
    assert!(
        matches!(
            res,
            Err(MainnetAuthorizationError::Refused(
                P::DeadlineElapsed | P::Expired
            ))
        ),
        "expired classic request must refuse before mint: {res:?}"
    );
    assert_eq!(classic.store_bytes(), classic_before);
    drop(classic);

    // 2. Soroban X402Create refuses foreign-network intent before mint.
    let create_fx = checked_testnet::TestnetSorobanFixture::new(
        "r7-create",
        MainnetConsumer::X402Create,
        true,
        TESTNET_TOKEN,
        TESTNET_NONCE,
    )
    .await;
    let create_before = create_fx.store_bytes();
    let foreign_intent = SorobanIntent {
        consumer: MainnetConsumer::X402Create,
        root_invocation: &create_fx.root,
        network_id: network_id(MAINNET_PASSPHRASE),
    };
    let create_authority = create_fx.authority();
    let err = resolve_soroban_intent(SorobanIntentRequest {
        context: &create_fx.context,
        intent: &foreign_intent,
        nonce: create_fx.nonce,
        signature_expiration_ledger: create_fx.expiration_ledger,
        client: &create_fx.client,
        probe_deadline: Duration::from_secs(5),
        witness: None,
        signer: &create_fx.agent,
        policy: &create_fx.policy,
        enablement: &create_fx.enablement,
        authority: &create_authority,
        audit: checked_testnet::audit_proof(&create_fx.f),
        store: &create_fx.store,
        authenticated: None,
        operation: Some(create_fx.link),
    })
    .await
    .unwrap_err();
    assert_eq!(
        err,
        MainnetAuthorizationError::Refused(P::IntentNetworkMismatch)
    );
    assert_eq!(create_fx.store_bytes(), create_before);
    drop(create_fx);

    // 3. Authenticated Soroban intents require a real message receipt and
    // refuse wrong-store continuation with StoreMismatch without mutating
    // either store.
    let auth_fx = checked_testnet::TestnetSorobanFixture::new(
        "r7-authenticated",
        MainnetConsumer::X402Authenticated,
        true,
        TESTNET_TOKEN,
        TESTNET_NONCE,
    )
    .await;
    let before_missing = auth_fx.store_bytes();
    let valid_intent = auth_fx.intent();
    let auth_authority = auth_fx.authority();
    let missing_receipt = resolve_soroban_intent(SorobanIntentRequest {
        context: &auth_fx.context,
        intent: &valid_intent,
        nonce: auth_fx.nonce,
        signature_expiration_ledger: auth_fx.expiration_ledger,
        client: &auth_fx.client,
        probe_deadline: Duration::from_secs(5),
        witness: None,
        signer: &auth_fx.agent,
        policy: &auth_fx.policy,
        enablement: &auth_fx.enablement,
        authority: &auth_authority,
        audit: checked_testnet::audit_proof(&auth_fx.f),
        store: &auth_fx.store,
        authenticated: None,
        operation: Some(auth_fx.link),
    })
    .await
    .unwrap_err();
    assert_eq!(
        missing_receipt,
        MainnetAuthorizationError::Refused(P::IntentRecordMismatch)
    );
    assert_eq!(auth_fx.store_bytes(), before_missing);

    // Continuing an authenticated Soroban intent against a second store of the
    // same profile refuses with StoreMismatch and leaves both stores unchanged.
    let intent_auth = auth_fx.resolve_intent().await;
    let s1_after_mint = auth_fx.store_bytes();
    let wrapper = SorobanAuthPayload::authorized(
        &auth_fx.preimage(AuthCredentialsVersion::V2),
        MainnetConsumer::X402Authenticated,
        &auth_fx.agent.public_key(),
        intent_auth,
    )
    .unwrap();
    assert_eq!(auth_fx.store_bytes(), s1_after_mint);
    let signed = wrapper.into_authorization_for_test().into_signed();

    let foreign_store_path = auth_fx.f.home().join("same-profile-foreign-store");
    let foreign_store = PersistedWindowStore::at_path(foreign_store_path.clone());
    assert!(!foreign_store_path.exists());
    let err = consume_soroban_intent(&auth_fx.context, signed, &valid_intent, &foreign_store)
        .unwrap_err();
    assert_eq!(err, MainnetAuthorizationError::Refused(P::StoreMismatch));
    assert_eq!(auth_fx.store_bytes(), s1_after_mint);
    assert!(!foreign_store_path.exists());

    // Consuming a message authorization against another store of the same
    // profile refuses with StoreMismatch without mutating either store.
    let msg_fx = checked_testnet::TestnetSorobanFixture::new(
        "r7-message-store",
        MainnetConsumer::X402Authenticated,
        false,
        TESTNET_TOKEN,
        TESTNET_NONCE,
    )
    .await;
    let msg_intent = msg_fx.intent();
    let msg_facts = msg_fx.message_facts();
    let msg_authority = msg_fx.authority();
    let msg_auth = resolve_message_sign(MessageSignRequest {
        approval_operation: None,
        context: &msg_fx.context,
        consumer: MainnetConsumer::X402Authenticated,
        intent: &msg_intent,
        message: &msg_facts,
        policy: &msg_fx.policy,
        enablement: &msg_fx.enablement,
        authority: &msg_authority,
        audit: checked_testnet::audit_proof(&msg_fx.f),
        store: &msg_fx.store,
    })
    .unwrap();
    let msg_s1_before = msg_fx.store_bytes();
    let msg_s2_path = msg_fx.f.home().join("same-profile-foreign-msg-store");
    let msg_s2 = PersistedWindowStore::at_path(msg_s2_path.clone());
    let msg_err = consume_message_sign(&msg_fx.context, msg_auth, &msg_s2).unwrap_err();
    assert_eq!(
        msg_err,
        MainnetAuthorizationError::Refused(P::StoreMismatch)
    );
    assert_eq!(msg_fx.store_bytes(), msg_s1_before);
    assert!(!msg_s2_path.exists());

    // 4. Protected-Testnet runtime write latch remains intact.
    let latch_err = runtime_write_latch(
        auth_fx.f.name(),
        auth_fx.context.profile().protection_requirements(),
    )
    .unwrap_err();
    assert!(matches!(
        latch_err,
        WalletError::Validation(ValidationError::ProtectedWritesUnavailable { .. })
    ));
    assert_eq!(latch_err.code(), "profile.protected_writes_unavailable");
}

/// Counts typed transaction and Soroban calls before delegating to a device.
pub(crate) struct CountedDevice {
    pub(crate) device: crate::signing::HardwareSigningKey,
    pub(crate) calls: std::sync::atomic::AtomicUsize,
}

#[async_trait::async_trait]
impl Signer for CountedDevice {
    async fn sign_tx_payload(&self, payload: &TxSigningPayload) -> Result<[u8; 64], WalletError> {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.device.sign_tx_payload(payload).await
    }

    async fn sign_soroban_address_auth_payload(
        &self,
        payload: &SorobanAuthPayload,
    ) -> Result<[u8; 64], WalletError> {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.device.sign_soroban_address_auth_payload(payload).await
    }

    async fn public_key(&self) -> Result<stellar_strkey::ed25519::PublicKey, WalletError> {
        unreachable!("authorized entry must not read the signer key")
    }

    async fn sign_auth_digest(&self, _: &SmartAccountAuthDigest) -> Result<[u8; 64], WalletError> {
        unreachable!()
    }

    async fn sign_message(&self, _: &MessagePayload) -> Result<[u8; 64], WalletError> {
        unreachable!()
    }

    async fn sign_webauthn_assertion(
        &self,
        _: &SmartAccountAuthDigest,
        _: &[u8],
    ) -> Result<crate::signing::WebAuthnAssertion, WalletError> {
        unreachable!()
    }
}

/// Minimal mock `stellar_ledger::Exchange` for both-build `HardwareSigningKey`
/// checked-signing tests.
pub(crate) struct ScriptedLedgerExchange {
    answers: std::sync::Mutex<std::collections::VecDeque<Vec<u8>>>,
    ins_seen: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
    stall: bool,
}

impl ScriptedLedgerExchange {
    pub(crate) fn from_answers(
        answers: Vec<Vec<u8>>,
    ) -> (Self, std::sync::Arc<std::sync::Mutex<Vec<u8>>>) {
        let ins_seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut queue = std::collections::VecDeque::new();
        for mut answer in answers {
            answer.extend_from_slice(&[0x90, 0x00]);
            queue.push_back(answer);
        }
        (
            Self {
                answers: std::sync::Mutex::new(queue),
                ins_seen: std::sync::Arc::clone(&ins_seen),
                stall: false,
            },
            ins_seen,
        )
    }

    pub(crate) fn retcode_after_key(
        key: [u8; 32],
        retcode: u16,
    ) -> (Self, std::sync::Arc<std::sync::Mutex<Vec<u8>>>) {
        let ins_seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut queue = std::collections::VecDeque::new();
        let mut first = key.to_vec();
        first.extend_from_slice(&[0x90, 0x00]);
        queue.push_back(first);
        queue.push_back(retcode.to_be_bytes().to_vec());
        // A second attempt can reach signing instead of exhausting the script at key lookup.
        let mut retry_key = key.to_vec();
        retry_key.extend_from_slice(&[0x90, 0x00]);
        queue.push_back(retry_key);
        queue.push_back(retcode.to_be_bytes().to_vec());
        (
            Self {
                answers: std::sync::Mutex::new(queue),
                ins_seen: std::sync::Arc::clone(&ins_seen),
                stall: false,
            },
            ins_seen,
        )
    }

    pub(crate) fn stalling() -> (Self, std::sync::Arc<std::sync::Mutex<Vec<u8>>>) {
        let ins_seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        (
            Self {
                answers: std::sync::Mutex::new(std::collections::VecDeque::new()),
                ins_seen: std::sync::Arc::clone(&ins_seen),
                stall: true,
            },
            ins_seen,
        )
    }
}

#[async_trait::async_trait]
impl stellar_ledger::Exchange for ScriptedLedgerExchange {
    type Error = std::io::Error;
    type AnswerType = Vec<u8>;

    async fn exchange<I>(
        &self,
        command: &ledger_apdu::APDUCommand<I>,
    ) -> Result<ledger_apdu::APDUAnswer<Self::AnswerType>, Self::Error>
    where
        I: std::ops::Deref<Target = [u8]> + Send + Sync,
    {
        self.ins_seen.lock().unwrap().push(command.ins);
        if self.stall {
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
            return Err(std::io::Error::other("stalled"));
        }
        let raw = self
            .answers
            .lock()
            .unwrap()
            .pop_front()
            .ok_or_else(|| std::io::Error::other("device disconnected"))?;
        ledger_apdu::APDUAnswer::from_answer(raw).map_err(|_| std::io::Error::other("short apdu"))
    }
}

/// Checked Testnet transaction and Soroban payloads execute through public
/// entries and return same-chain ownership in both builds, while Mainnet alias
/// inference type-checks without constructing a Mainnet value.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn checked_signing_uses_the_owned_chain() {
    use ed25519_dalek::{Signature as DalekSignature, VerifyingKey};
    use stellar_xdr::ReadXdr as _;

    use crate::Testnet;
    use crate::mainnet::authorization::{
        MainnetSignedSorobanIntent, MainnetTxSignAuthorization, SignedSorobanIntent,
    };
    use crate::signing::envelope_signing::attach_signature_authorized;

    // Compile-positive Mainnet alias inference in both builds without runtime Mainnet values.
    async fn _mainnet_inferred_aliases(
        xdr: &str,
        tx_auth: &MainnetTxSignAuthorization,
        soroban_payload: MainnetSorobanAuthPayload,
        signer: &(dyn Signer + Send + Sync),
    ) {
        let _: Result<String, WalletError> = attach_signature_authorized(
            xdr,
            signer,
            MAINNET_PASSPHRASE,
            MainnetConsumer::CliPay,
            tx_auth,
        )
        .await;
        let _: Result<([u8; 64], MainnetSignedSorobanIntent), AuthorizedPayloadError> =
            soroban_payload.sign(signer).await;
    }

    // 1. Checked Testnet Tx via public attach_signature_authorized.
    let tx_fx = checked_testnet::TestnetClassicFixture::new("r1-checked-tx").await;
    let tx_auth = tx_fx.resolve_ordinary().await;
    let signer = crate::signing::SoftwareSigningKey::new_from_bytes(TESTNET_SIGNER_SEED);
    let signed_xdr = attach_signature_authorized(
        tx_fx.source.envelope_xdr(),
        &signer,
        TESTNET_PASSPHRASE,
        MainnetConsumer::CliPay,
        &tx_auth,
    )
    .await
    .unwrap();
    let TransactionEnvelope::Tx(v1) =
        TransactionEnvelope::from_xdr_base64(&signed_xdr, Limits::none()).unwrap()
    else {
        panic!("expected V1 Tx envelope");
    };
    assert_eq!(v1.signatures.len(), 1);
    let agent_key = checked_testnet::signer_pubkey();
    assert_eq!(v1.signatures[0].hint.0, agent_key[28..32]);
    let expected_tx_hash = TxSigningPayload::for_envelope(&tx_fx.envelope, TESTNET_PASSPHRASE)
        .unwrap()
        .as_bytes()
        .to_owned();
    let sig_bytes: [u8; 64] = v1.signatures[0].signature.0.as_slice().try_into().unwrap();
    VerifyingKey::from_bytes(&agent_key)
        .unwrap()
        .verify_strict(&expected_tx_hash, &DalekSignature::from_bytes(&sig_bytes))
        .unwrap();

    // 2. Checked Testnet Soroban V1 & V2 via public AuthorizedSorobanAuthPayload<Testnet>::sign.
    for version in [AuthCredentialsVersion::V1, AuthCredentialsVersion::V2] {
        let fx = checked_testnet::TestnetSorobanFixture::new(
            &format!("r1-checked-soroban-{version:?}"),
            MainnetConsumer::X402Create,
            false,
            checked_testnet::native_testnet_sac(),
            if version == AuthCredentialsVersion::V1 {
                101
            } else {
                102
            },
        )
        .await;
        let auth = fx.resolve_intent().await;
        let id = auth.id();
        let preimage = fx.preimage(version);
        let wrapper: AuthorizedSorobanAuthPayload<Testnet> =
            SorobanAuthPayload::authorized(&preimage, fx.consumer, &agent_key, auth).unwrap();
        let (sig, signed_intent): ([u8; 64], Authorization<Testnet, SignedSorobanIntent>) =
            wrapper.sign(&signer).await.unwrap();
        assert_eq!(signed_intent.id(), id);
        let expected_hash: [u8; 32] =
            Sha256::digest(preimage.to_xdr(Limits::none()).unwrap()).into();
        VerifyingKey::from_bytes(&agent_key)
            .unwrap()
            .verify_strict(&expected_hash, &DalekSignature::from_bytes(&sig))
            .unwrap();
    }
}

/// Durable claim precedes all Soroban signer calls on checked Testnet V1/V2;
/// invalidated, repeated, write-failed, and expired cases make zero signer calls;
/// wrong key after claim leaves claimed spend and zero sign primitive invocations.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn checked_soroban_claim_precedes_all_signer_calls() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct ObservingSigner {
        inner: crate::signing::SoftwareSigningKey,
        store_path: std::path::PathBuf,
        profile: stellar_agent_core::profile::Profile,
        now_ms: u64,
        pk_calls: AtomicUsize,
        sign_calls: AtomicUsize,
        saw_claimed: std::sync::Mutex<Vec<bool>>,
    }

    #[async_trait::async_trait]
    impl Signer for ObservingSigner {
        async fn sign_tx_payload(&self, p: &TxSigningPayload) -> Result<[u8; 64], WalletError> {
            self.inner.sign_tx_payload(p).await
        }
        async fn sign_auth_digest(
            &self,
            d: &SmartAccountAuthDigest,
        ) -> Result<[u8; 64], WalletError> {
            self.inner.sign_auth_digest(d).await
        }
        async fn sign_soroban_address_auth_payload(
            &self,
            p: &SorobanAuthPayload,
        ) -> Result<[u8; 64], WalletError> {
            self.sign_calls.fetch_add(1, Ordering::SeqCst);
            let store = crate::policy_state::PersistedWindowStore::at_path(self.store_path.clone());
            let open = store
                .open_authorizations(&self.profile, self.now_ms)
                .unwrap();
            self.saw_claimed
                .lock()
                .unwrap()
                .push(open.iter().any(|entry| entry.claimed_at_ms.is_some()));
            self.inner.sign_soroban_address_auth_payload(p).await
        }
        async fn sign_message(&self, p: &MessagePayload) -> Result<[u8; 64], WalletError> {
            self.inner.sign_message(p).await
        }
        async fn sign_webauthn_assertion(
            &self,
            d: &SmartAccountAuthDigest,
            id: &[u8],
        ) -> Result<crate::signing::WebAuthnAssertion, WalletError> {
            self.inner.sign_webauthn_assertion(d, id).await
        }
        async fn public_key(&self) -> Result<stellar_strkey::ed25519::PublicKey, WalletError> {
            self.pk_calls.fetch_add(1, Ordering::SeqCst);
            self.inner.public_key().await
        }
    }

    let agent_key = checked_testnet::signer_pubkey();
    let other_key = checked_testnet::other_pubkey();

    // 1. Valid callback observes Claimed already persisted on V1 & V2 with 0 public_key calls.
    for version in [AuthCredentialsVersion::V1, AuthCredentialsVersion::V2] {
        let fx = checked_testnet::TestnetSorobanFixture::new(
            &format!("r3-soroban-ok-{version:?}"),
            MainnetConsumer::X402Create,
            false,
            checked_testnet::native_testnet_sac(),
            if version == AuthCredentialsVersion::V1 {
                201
            } else {
                202
            },
        )
        .await;
        let auth = fx.resolve_intent().await;
        let payload =
            SorobanAuthPayload::authorized(&fx.preimage(version), fx.consumer, &agent_key, auth)
                .unwrap();
        let signer = ObservingSigner {
            inner: crate::signing::SoftwareSigningKey::new_from_bytes(TESTNET_SIGNER_SEED),
            store_path: fx.store.path().to_path_buf(),
            profile: fx.f.profile().clone(),
            now_ms: fx.now,
            pk_calls: AtomicUsize::new(0),
            sign_calls: AtomicUsize::new(0),
            saw_claimed: std::sync::Mutex::new(Vec::new()),
        };
        let _ = payload.sign(&signer).await.unwrap();
        assert_eq!(signer.pk_calls.load(Ordering::SeqCst), 0, "{version:?}");
        assert_eq!(signer.sign_calls.load(Ordering::SeqCst), 1, "{version:?}");
        assert_eq!(*signer.saw_claimed.lock().unwrap(), [true], "{version:?}");
    }

    // 2. Invalidated authorization + wrong-key signer makes 0 calls.
    {
        let fx = checked_testnet::TestnetSorobanFixture::new(
            "r3-soroban-invalidated",
            MainnetConsumer::X402Create,
            false,
            checked_testnet::native_testnet_sac(),
            203,
        )
        .await;
        let auth = fx.resolve_intent().await;
        let id = auth.id();
        let payload = SorobanAuthPayload::authorized(
            &fx.preimage(AuthCredentialsVersion::V1),
            fx.consumer,
            &agent_key,
            auth,
        )
        .unwrap();
        fx.invalidate_unused(id);
        let wrong_signer = crate::signing::test_doubles::CountingSigner::new(TESTNET_OTHER_SEED);
        assert!(matches!(
            payload.sign(&wrong_signer).await,
            Err(AuthorizedPayloadError::Refused(
                MainnetAuthorizationError::Refused(P::NotOpen)
            ))
        ));
        assert_eq!(wrong_signer.public_key_calls(), 0);
        assert_eq!(wrong_signer.sign_calls(), 0);
    }

    // 3. Write-failed claim + wrong-key signer makes 0 calls and leaves record Open.
    {
        let fx = checked_testnet::TestnetSorobanFixture::new(
            "r3-soroban-write-fail",
            MainnetConsumer::X402Create,
            false,
            checked_testnet::native_testnet_sac(),
            204,
        )
        .await;
        let auth = fx.resolve_intent().await;
        let id = auth.id();
        let payload = SorobanAuthPayload::authorized(
            &fx.preimage(AuthCredentialsVersion::V2),
            fx.consumer,
            &agent_key,
            auth,
        )
        .unwrap();
        let wrong_signer = crate::signing::test_doubles::CountingSigner::new(TESTNET_OTHER_SEED);
        let armed = crate::policy_state::store::fail_store_writes();
        assert!(matches!(
            payload.sign(&wrong_signer).await,
            Err(AuthorizedPayloadError::Refused(
                MainnetAuthorizationError::Refused(P::StoreUnavailable)
            ))
        ));
        drop(armed);
        assert_eq!(wrong_signer.public_key_calls(), 0);
        assert_eq!(wrong_signer.sign_calls(), 0);
        let open = fx
            .store
            .open_authorizations(fx.f.profile(), fx.now)
            .unwrap();
        assert_eq!(open.len(), 1);
        assert_eq!(open[0].id, id);
        assert!(open[0].claimed_at_ms.is_none());
    }

    // 4. Expired authorization + refusing device refuses Expired before claim with 0 device calls.
    {
        let fx = checked_testnet::TestnetSorobanFixture::new(
            "r3-soroban-expired",
            MainnetConsumer::X402Create,
            false,
            checked_testnet::native_testnet_sac(),
            205,
        )
        .await;
        let auth = fx.resolve_intent().await;
        let expires = auth.expires_at_ms();
        let payload = SorobanAuthPayload::authorized(
            &fx.preimage(AuthCredentialsVersion::V1),
            fx.consumer,
            &agent_key,
            auth,
        )
        .unwrap();
        fx.clock.set(expires);
        let (exchange, ins_seen) = ScriptedLedgerExchange::retcode_after_key(agent_key, 0x6985);
        let device = crate::signing::HardwareSigningKey::new(exchange);
        assert!(matches!(
            payload.sign(&device).await,
            Err(AuthorizedPayloadError::Refused(
                MainnetAuthorizationError::Refused(P::Expired)
            ))
        ));
        assert!(ins_seen.lock().unwrap().is_empty());
        assert!(fx.store_json()["authorizations"][0]["state"] == "open");
    }

    // 4b. Expired + invalidated authorization refuses Expired before touching the claim store.
    {
        let fx = checked_testnet::TestnetSorobanFixture::new(
            "r3-soroban-expired-invalidated",
            MainnetConsumer::X402Create,
            false,
            checked_testnet::native_testnet_sac(),
            207,
        )
        .await;
        let auth = fx.resolve_intent().await;
        let id = auth.id();
        let expires = auth.expires_at_ms();
        let payload = SorobanAuthPayload::authorized(
            &fx.preimage(AuthCredentialsVersion::V1),
            fx.consumer,
            &agent_key,
            auth,
        )
        .unwrap();
        fx.invalidate_unused(id);
        fx.clock.set(expires);
        let (exchange, ins_seen) = ScriptedLedgerExchange::retcode_after_key(agent_key, 0x6985);
        let device = crate::signing::HardwareSigningKey::new(exchange);
        assert!(matches!(
            payload.sign(&device).await,
            Err(AuthorizedPayloadError::Refused(
                MainnetAuthorizationError::Refused(P::Expired)
            ))
        ));
        assert!(ins_seen.lock().unwrap().is_empty());
    }

    // 5. Wrong hardware key after successful claim leaves Claimed spend and 0 sign APDUs.
    {
        let fx = checked_testnet::TestnetSorobanFixture::new(
            "r3-soroban-wrong-hw",
            MainnetConsumer::X402Create,
            false,
            checked_testnet::native_testnet_sac(),
            206,
        )
        .await;
        let auth = fx.resolve_intent().await;
        let id = auth.id();
        let payload = SorobanAuthPayload::authorized(
            &fx.preimage(AuthCredentialsVersion::V2),
            fx.consumer,
            &agent_key,
            auth,
        )
        .unwrap();
        let (exchange, ins_seen) = ScriptedLedgerExchange::from_answers(vec![other_key.to_vec()]);
        let device = crate::signing::HardwareSigningKey::new(exchange);
        let (warnings, _guard) =
            stellar_agent_test_support::WarningCapture::capture(Some("stellar_agent_network"));
        let err = payload.sign(&device).await.unwrap_err();
        assert!(matches!(
            &err,
            AuthorizedPayloadError::Wallet(e) if e.code() == "network.mainnet_authorization_refused"
        ));
        assert_eq!(
            crate::signing::test_doubles::refused_preconditions(&warnings),
            ["signer_key_mismatch"]
        );
        let seen = Arc::clone(&ins_seen);
        assert_eq!(seen.lock().unwrap().as_slice(), &[0x02]);
        assert_eq!(fx.store_json()["authorizations"][0]["state"], "claimed");
        assert!(matches!(
            crate::mainnet::resolve::invalidate_unconsumed(
                &fx.store,
                &fx.context,
                id,
                crate::mainnet::resolve::InvalidationStage::SignerUnavailable
            ),
            Err(MainnetAuthorizationError::Refused(P::NotOpen))
        ));
    }
}

/// Soroban user refusal, device error, timeout, bad response, and a
/// cancelled post-claim future produce no signed intent and leave claimed spend
/// durable across store reopen; competing claim against the same store record
/// refuses `NotOpen`.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn checked_soroban_attempt_is_single_use_after_refusal() {
    let agent_key = checked_testnet::signer_pubkey();

    // 1. Hardware user refusal (0x6985), device error (empty queue -> disconnect),
    //    timeout (stalling exchange), and bad response (short 12-byte sig).
    let cases = [
        ("r4-soroban-refused", 301_i64, "auth.hardware_user_refused"),
        (
            "r4-soroban-dev-err",
            302_i64,
            "wallet_state.hardware_not_found",
        ),
        (
            "r4-soroban-timeout",
            303_i64,
            "wallet_state.hardware_timeout",
        ),
        ("r4-soroban-bad-resp", 304_i64, "internal.unexpected_state"),
    ];
    for (label, nonce, expected_code) in cases {
        let fx = checked_testnet::TestnetSorobanFixture::new(
            label,
            MainnetConsumer::X402Create,
            false,
            checked_testnet::native_testnet_sac(),
            nonce,
        )
        .await;
        let auth = fx.resolve_intent().await;
        let id = auth.id();
        let payload = SorobanAuthPayload::authorized(
            &fx.preimage(AuthCredentialsVersion::V1),
            fx.consumer,
            &agent_key,
            auth,
        )
        .unwrap();
        let (device, ins_seen) = match label {
            "r4-soroban-refused" => {
                let (ex, seen) = ScriptedLedgerExchange::retcode_after_key(agent_key, 0x6985);
                (crate::signing::HardwareSigningKey::new(ex), seen)
            }
            "r4-soroban-dev-err" => {
                let (ex, seen) = ScriptedLedgerExchange::from_answers(vec![]);
                (crate::signing::HardwareSigningKey::new(ex), seen)
            }
            "r4-soroban-timeout" => {
                let (ex, seen) = ScriptedLedgerExchange::stalling();
                (
                    crate::signing::HardwareSigningKey::new(ex)
                        .with_timeout(std::time::Duration::from_millis(10)),
                    seen,
                )
            }
            _ => {
                let (ex, seen) = ScriptedLedgerExchange::from_answers(vec![
                    agent_key.to_vec(),
                    vec![0x5a; 12],
                    agent_key.to_vec(),
                    vec![0x5a; 12],
                ]);
                (crate::signing::HardwareSigningKey::new(ex), seen)
            }
        };
        let device = CountedDevice {
            device,
            calls: std::sync::atomic::AtomicUsize::new(0),
        };
        let holds_before = fx.store_json()["holds"].clone();
        let err = payload.sign(&device).await.unwrap_err();
        assert_eq!(err.report("test").code(), expected_code, "{label}");
        assert_eq!(
            device.calls.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "{label}: initial typed signing calls"
        );
        let expected_commands: &[u8] = match label {
            "r4-soroban-refused" | "r4-soroban-bad-resp" => &[0x02, 0x08],
            _ => &[0x02],
        };
        assert_eq!(
            ins_seen.lock().unwrap().as_slice(),
            expected_commands,
            "{label}: initial device commands"
        );
        assert_eq!(fx.store_json()["holds"], holds_before, "{label}: holds");
        assert_eq!(
            fx.store_json()["authorizations"][0]["state"],
            "claimed",
            "{label}"
        );
        let reopened =
            crate::policy_state::PersistedWindowStore::at_path(fx.store.path().to_path_buf());
        let open = reopened
            .open_authorizations(fx.f.profile(), fx.now)
            .unwrap();
        assert_eq!(open.len(), 1, "{label}");
        assert_eq!(open[0].id, id, "{label}");
        assert!(open[0].claimed_at_ms.is_some(), "{label}");
        assert!(matches!(
            crate::mainnet::resolve::invalidate_unconsumed(
                &reopened,
                &fx.context,
                id,
                crate::mainnet::resolve::InvalidationStage::SignRefused
            ),
            Err(MainnetAuthorizationError::Refused(P::NotOpen))
        ));
    }

    // 2. Cancelled post-claim future leaves record durably Claimed; store-level competing claim refuses.
    {
        struct BlockingSigner {
            entered: tokio::sync::Notify,
            gate: tokio::sync::Notify,
        }

        #[async_trait::async_trait]
        impl Signer for BlockingSigner {
            async fn sign_tx_payload(&self, _: &TxSigningPayload) -> Result<[u8; 64], WalletError> {
                unreachable!()
            }
            async fn sign_auth_digest(
                &self,
                _: &SmartAccountAuthDigest,
            ) -> Result<[u8; 64], WalletError> {
                unreachable!()
            }
            async fn sign_soroban_address_auth_payload(
                &self,
                _: &SorobanAuthPayload,
            ) -> Result<[u8; 64], WalletError> {
                self.entered.notify_one();
                self.gate.notified().await;
                Ok([0; 64])
            }
            async fn sign_message(&self, _: &MessagePayload) -> Result<[u8; 64], WalletError> {
                unreachable!()
            }
            async fn sign_webauthn_assertion(
                &self,
                _: &SmartAccountAuthDigest,
                _: &[u8],
            ) -> Result<crate::signing::WebAuthnAssertion, WalletError> {
                unreachable!()
            }
            async fn public_key(&self) -> Result<stellar_strkey::ed25519::PublicKey, WalletError> {
                Ok(stellar_strkey::ed25519::PublicKey(
                    checked_testnet::signer_pubkey(),
                ))
            }
        }

        let fx = checked_testnet::TestnetSorobanFixture::new(
            "r4-soroban-cancel",
            MainnetConsumer::X402Create,
            false,
            checked_testnet::native_testnet_sac(),
            305,
        )
        .await;
        let auth = fx.resolve_intent().await;
        let id = auth.id();
        let payload = SorobanAuthPayload::authorized(
            &fx.preimage(AuthCredentialsVersion::V2),
            fx.consumer,
            &agent_key,
            auth,
        )
        .unwrap();
        let signer = std::sync::Arc::new(BlockingSigner {
            entered: tokio::sync::Notify::new(),
            gate: tokio::sync::Notify::new(),
        });
        let signer_ref = std::sync::Arc::clone(&signer);
        {
            let fut = payload.sign(signer_ref.as_ref());
            tokio::pin!(fut);
            tokio::select! {
                _ = &mut fut => panic!("blocking signer must not finish"),
                () = signer.entered.notified() => {}
            }
        }
        assert_eq!(fx.store_json()["authorizations"][0]["state"], "claimed");
        let reopened =
            crate::policy_state::PersistedWindowStore::at_path(fx.store.path().to_path_buf());
        assert!(matches!(
            crate::mainnet::resolve::invalidate_unconsumed(
                &reopened,
                &fx.context,
                id,
                crate::mainnet::resolve::InvalidationStage::SignRefused
            ),
            Err(MainnetAuthorizationError::Refused(P::NotOpen))
        ));
    }
}

/// Software and mock hardware Soroban signatures match independent bytes;
/// wrong-key custom signer, corrupted, other-domain, and other-chain signatures
/// refuse `SignatureInvalid`; pre-issue and at-expiry refuse before claim;
/// post-sign expiry and clock failure discard results; late+corrupt yields
/// `Expired` first; claimed holds remain intact.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn checked_soroban_results_require_fresh_valid_signatures() {
    use ed25519_dalek::{Signer as _, SigningKey};

    struct CustomSorobanSigner<F: Fn(&SorobanAuthPayload) -> [u8; 64] + Send + Sync> {
        produce: F,
    }

    #[async_trait::async_trait]
    impl<F: Fn(&SorobanAuthPayload) -> [u8; 64] + Send + Sync> Signer for CustomSorobanSigner<F> {
        async fn sign_tx_payload(&self, _: &TxSigningPayload) -> Result<[u8; 64], WalletError> {
            unreachable!()
        }
        async fn sign_auth_digest(
            &self,
            _: &SmartAccountAuthDigest,
        ) -> Result<[u8; 64], WalletError> {
            unreachable!()
        }
        async fn sign_soroban_address_auth_payload(
            &self,
            p: &SorobanAuthPayload,
        ) -> Result<[u8; 64], WalletError> {
            Ok((self.produce)(p))
        }
        async fn sign_message(&self, _: &MessagePayload) -> Result<[u8; 64], WalletError> {
            unreachable!()
        }
        async fn sign_webauthn_assertion(
            &self,
            _: &SmartAccountAuthDigest,
            _: &[u8],
        ) -> Result<crate::signing::WebAuthnAssertion, WalletError> {
            unreachable!()
        }
        async fn public_key(&self) -> Result<stellar_strkey::ed25519::PublicKey, WalletError> {
            unreachable!("wrapper must not call public_key")
        }
    }

    let agent_key = checked_testnet::signer_pubkey();
    let agent_dalek = SigningKey::from_bytes(&TESTNET_SIGNER_SEED);
    let other_dalek = SigningKey::from_bytes(&TESTNET_OTHER_SEED);

    // 1. Software & mock hardware success at exact boundaries (issued and expires - 1).
    for (label, nonce, use_hw, at_end_minus_one) in [
        ("r5-soroban-sw-start", 401_i64, false, false),
        ("r5-soroban-hw-end", 402_i64, true, true),
    ] {
        let fx = checked_testnet::TestnetSorobanFixture::new(
            label,
            MainnetConsumer::X402Create,
            false,
            checked_testnet::native_testnet_sac(),
            nonce,
        )
        .await;
        let auth = fx.resolve_intent().await;
        let expires = auth.expires_at_ms();
        let preimage = fx.preimage(AuthCredentialsVersion::V1);
        let expected_hash: [u8; 32] =
            Sha256::digest(preimage.to_xdr(Limits::none()).unwrap()).into();
        let expected_sig = agent_dalek.sign(&expected_hash).to_bytes();
        let payload =
            SorobanAuthPayload::authorized(&preimage, fx.consumer, &agent_key, auth).unwrap();
        if at_end_minus_one {
            fx.clock.set(expires - 1);
        }
        let (sig, _signed) = if use_hw {
            let (ex, ins_seen) = ScriptedLedgerExchange::from_answers(vec![
                agent_key.to_vec(),
                expected_sig.to_vec(),
            ]);
            let hw = crate::signing::HardwareSigningKey::new(ex);
            let res = payload.sign(&hw).await.unwrap();
            assert_eq!(ins_seen.lock().unwrap().as_slice(), &[0x02, 0x08]);
            res
        } else {
            let sw = crate::signing::SoftwareSigningKey::new_from_bytes(TESTNET_SIGNER_SEED);
            payload.sign(&sw).await.unwrap()
        };
        assert_eq!(sig, expected_sig, "{label}");
    }

    // 2. Pre-issue refuses NotYetValid before claim (0 signer calls).
    {
        let fx = checked_testnet::TestnetSorobanFixture::new(
            "r5-soroban-pre-issue",
            MainnetConsumer::X402Create,
            false,
            checked_testnet::native_testnet_sac(),
            403,
        )
        .await;
        let auth = fx.resolve_intent().await;
        let payload = SorobanAuthPayload::authorized(
            &fx.preimage(AuthCredentialsVersion::V1),
            fx.consumer,
            &agent_key,
            auth,
        )
        .unwrap();
        fx.clock.set(fx.now - 1);
        let signer = crate::signing::test_doubles::CountingSigner::new(TESTNET_SIGNER_SEED);
        assert!(matches!(
            payload.sign(&signer).await,
            Err(AuthorizedPayloadError::Refused(
                MainnetAuthorizationError::Refused(P::NotYetValid)
            ))
        ));
        assert_eq!(signer.key_accesses(), 0);
        assert_eq!(fx.store_json()["authorizations"][0]["state"], "open");
    }

    // 3. Wrong-key custom signer, corrupted sig, other-domain sig, other-chain sig all refuse SignatureInvalid.
    for kind in ["wrong_key", "corrupt", "other_domain", "other_chain"] {
        let fx = checked_testnet::TestnetSorobanFixture::new(
            &format!("r5-soroban-bad-{kind}"),
            MainnetConsumer::X402Create,
            false,
            checked_testnet::native_testnet_sac(),
            410 + match kind {
                "wrong_key" => 1,
                "corrupt" => 2,
                "other_domain" => 3,
                _ => 4,
            },
        )
        .await;
        let auth = fx.resolve_intent().await;
        let preimage = fx.preimage(AuthCredentialsVersion::V2);
        let payload =
            SorobanAuthPayload::authorized(&preimage, fx.consumer, &agent_key, auth).unwrap();
        let other_chain_preimage = stellar_agent_soroban_auth::build_auth_preimage(
            AuthCredentialsVersion::V2,
            network_id(MAINNET_PASSPHRASE),
            fx.nonce,
            fx.expiration_ledger,
            &checked_testnet::account_of(agent_key),
            fx.root.clone(),
        );
        let other_chain_hash: [u8; 32] =
            Sha256::digest(other_chain_preimage.to_xdr(Limits::none()).unwrap()).into();
        let agent_ref = &agent_dalek;
        let other_ref = &other_dalek;
        let custom = CustomSorobanSigner {
            produce: move |p: &SorobanAuthPayload| match kind {
                "wrong_key" => other_ref.sign(p.as_bytes()).to_bytes(),
                "corrupt" => {
                    let mut sig = agent_ref.sign(p.as_bytes()).to_bytes();
                    sig[0] ^= 0xff;
                    sig
                }
                "other_domain" => {
                    let msg = MessagePayload::sep53(p.as_bytes());
                    agent_ref.sign(msg.as_bytes()).to_bytes()
                }
                _ => agent_ref.sign(&other_chain_hash).to_bytes(),
            },
        };
        assert!(
            matches!(
                payload.sign(&custom).await,
                Err(AuthorizedPayloadError::Refused(
                    MainnetAuthorizationError::Refused(P::SignatureInvalid)
                ))
            ),
            "{kind}"
        );
        assert_eq!(
            fx.store_json()["authorizations"][0]["state"],
            "claimed",
            "{kind}"
        );
    }

    // 4. Late+corrupt yields Expired first; post-sign clock error yields ClockError; both preserve Claimed.
    {
        let fx = checked_testnet::TestnetSorobanFixture::new(
            "r5-soroban-late-corrupt",
            MainnetConsumer::X402Create,
            false,
            checked_testnet::native_testnet_sac(),
            420,
        )
        .await;
        let auth = fx.resolve_intent().await;
        let expires = auth.expires_at_ms();
        let payload = SorobanAuthPayload::authorized(
            &fx.preimage(AuthCredentialsVersion::V1),
            fx.consumer,
            &agent_key,
            auth,
        )
        .unwrap();
        let clock = &fx.clock;
        let agent_ref = &agent_dalek;
        let late_corrupt = CustomSorobanSigner {
            produce: move |p: &SorobanAuthPayload| {
                clock.set(expires);
                let mut sig = agent_ref.sign(p.as_bytes()).to_bytes();
                sig[0] ^= 0xff;
                sig
            },
        };
        assert!(matches!(
            payload.sign(&late_corrupt).await,
            Err(AuthorizedPayloadError::Refused(
                MainnetAuthorizationError::Refused(P::Expired)
            ))
        ));
        assert_eq!(fx.store_json()["authorizations"][0]["state"], "claimed");
    }
    {
        let fx = checked_testnet::TestnetSorobanFixture::new(
            "r5-soroban-post-clock-err",
            MainnetConsumer::X402Create,
            false,
            checked_testnet::native_testnet_sac(),
            421,
        )
        .await;
        let auth = fx.resolve_intent().await;
        let payload = SorobanAuthPayload::authorized(
            &fx.preimage(AuthCredentialsVersion::V1),
            fx.consumer,
            &agent_key,
            auth,
        )
        .unwrap();
        let clock_slot: std::sync::Mutex<Option<crate::clock::TestClockGuard>> =
            std::sync::Mutex::new(None);
        let clock_err_signer = CustomSorobanSigner {
            produce: |p: &SorobanAuthPayload| {
                *clock_slot.lock().unwrap() = Some(crate::clock::set_clock_error_for_test());
                agent_dalek.sign(p.as_bytes()).to_bytes()
            },
        };
        let err = payload.sign(&clock_err_signer).await.unwrap_err();
        drop(clock_slot);
        assert!(matches!(
            err,
            AuthorizedPayloadError::Wallet(WalletError::WalletState(
                stellar_agent_core::error::WalletStateError::ClockError { .. }
            ))
        ));
        assert_eq!(fx.store_json()["authorizations"][0]["state"], "claimed");
    }
}

/// Checked signing enforces intent, receipt, and payload ownership boundaries:
/// foreign network/signer/consumer/entry facts refuse before signer use,
/// construction leaves the store Open with zero signing, X402Authenticated
/// retains its message receipt owner, and chain/signer checks precede
/// clock reads.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn checked_signing_preserves_predecessor_boundaries() {
    let agent_key = checked_testnet::signer_pubkey();
    let other_key = checked_testnet::other_pubkey();

    // X402Authenticated with real MessageUseReceipt<Testnet>: construction leaves
    //    store Open, preserves exact entry facts, and executes through public sign().
    let auth_fx = checked_testnet::TestnetSorobanFixture::new(
        "r8-x402-auth",
        MainnetConsumer::X402Authenticated,
        true,
        checked_testnet::native_testnet_sac(),
        501,
    )
    .await;
    assert!(auth_fx.receipt.is_some());
    let auth = auth_fx.resolve_intent().await;
    let id = auth.id();
    assert_eq!(
        auth.check_entry(auth_fx.nonce, auth_fx.expiration_ledger),
        Ok(())
    );
    assert_eq!(
        auth.check_entry(auth_fx.nonce + 1, auth_fx.expiration_ledger),
        Err(MainnetAuthorizationError::Refused(P::EntryNonce))
    );
    let store_before = auth_fx.store_bytes();
    let preimage = auth_fx.preimage(AuthCredentialsVersion::V2);
    let wrapper =
        SorobanAuthPayload::authorized(&preimage, auth_fx.consumer, &agent_key, auth).unwrap();
    assert_eq!(
        auth_fx.store_bytes(),
        store_before,
        "payload construction must leave the store Open and untouched"
    );
    let signer = crate::signing::test_doubles::CountingSigner::new(TESTNET_SIGNER_SEED);
    let (sig, signed) = wrapper.sign(&signer).await.unwrap();
    assert_eq!(signer.public_key_calls(), 0);
    assert_eq!(signer.sign_calls(), 1);
    let expected_hash: [u8; 32] = Sha256::digest(preimage.to_xdr(Limits::none()).unwrap()).into();
    assert!(signature_verifies(&agent_key, &expected_hash, &sig));
    assert_eq!(signed.id(), id);

    // 2. Wrong network, wrong signer, wrong consumer, wrong nonce all refuse BEFORE signer use,
    //    and chain/signer checks precede clock reads under a failing clock.
    let fx2 = checked_testnet::TestnetSorobanFixture::new(
        "r8-predecessor-refusals",
        MainnetConsumer::X402Create,
        false,
        checked_testnet::native_testnet_sac(),
        502,
    )
    .await;
    let auth2 = fx2.resolve_intent().await;
    let id2 = auth2.id();
    let mainnet_preimage = stellar_agent_soroban_auth::build_auth_preimage(
        AuthCredentialsVersion::V1,
        network_id(MAINNET_PASSPHRASE),
        fx2.nonce,
        fx2.expiration_ledger,
        &checked_testnet::account_of(agent_key),
        fx2.root.clone(),
    );
    {
        let _fail = crate::clock::set_clock_error_for_test();
        assert!(matches!(
            SorobanAuthPayload::authorized(&mainnet_preimage, fx2.consumer, &agent_key, auth2),
            Err(AuthorizedPayloadError::Refused(
                MainnetAuthorizationError::Refused(P::ChainMismatch)
            ))
        ));
    }
    fx2.clock.set(fx2.now);
    fx2.invalidate_unused(id2);

    let auth3 = fx2.resolve_intent().await;
    let id3 = auth3.id();
    {
        let _fail = crate::clock::set_clock_error_for_test();
        assert!(matches!(
            SorobanAuthPayload::authorized(
                &fx2.preimage(AuthCredentialsVersion::V1),
                fx2.consumer,
                &other_key,
                auth3,
            ),
            Err(AuthorizedPayloadError::Refused(
                MainnetAuthorizationError::Refused(P::SignerKeyMismatch)
            ))
        ));
    }
    fx2.clock.set(fx2.now);
    fx2.invalidate_unused(id3);

    // 3. TxSigningPayload::authorized alone leaves store Open and performs zero signing.
    let tx_fx = checked_testnet::TestnetClassicFixture::new("r8-tx-open").await;
    let tx_auth = tx_fx.resolve_ordinary().await;
    let tx_store_before = tx_fx.store_bytes();
    let tx_payload = TxSigningPayload::authorized(&tx_fx.envelope, &tx_auth).unwrap();
    assert_eq!(tx_fx.store_bytes(), tx_store_before);
    assert_eq!(tx_payload.binding.map(|b| b.signer), Some(agent_key));
    assert_eq!(tx_fx.store_json()["authorizations"][0]["state"], "open");
}

#[cfg(feature = "mainnet-write")]
mod authorized {
    use std::sync::{Arc, Mutex};

    use serial_test::serial;
    use stellar_agent_core::audit_log::AuditWriter;
    use stellar_agent_core::audit_log::writer::VerifiedTipFacts;
    use stellar_xdr::ReadXdr as _;
    use tempfile::TempDir;

    use super::*;
    use crate::clock::{set_clock_error_for_test, set_now_ms_for_test};
    use crate::mainnet::authorization::{
        MainnetSorobanIntentAuthorization, MainnetTxSignAuthorization,
    };
    use crate::mainnet::fixtures::{self, SIGNER_SEED, TTL_MS};
    use crate::policy_state::DomainBinding;
    use crate::signing::test_doubles::CountingSigner;
    use crate::submission_record::AuditWriterHandle;

    const NOW: u64 = 1_800_000_000_000;
    /// The nonce every Soroban authorization in this module binds.
    const NONCE: i64 = 7;
    /// The signature expiration ledger every Soroban authorization in
    /// this module binds.
    const EXPIRATION_LEDGER: u32 = 1_000;
    const OTHER_SEED: [u8; 32] = [0x3b; 32];

    /// A fixture profile with an unkeyed log, whose Approval headers carry
    /// the store access their expiry check reads under the enforcement.
    struct Case {
        _dir: TempDir,
        writer: AuditWriterHandle,
        /// The store access of the first header built; a later header's
        /// guard drops at once and restores this store.
        store:
            std::cell::RefCell<Option<stellar_agent_test_support::keyring_mock::DefaultStoreGuard>>,
    }

    impl Case {
        fn new() -> Self {
            let dir = TempDir::new().unwrap();
            let writer = Arc::new(Mutex::new(
                AuditWriter::open(dir.path().join("audit.jsonl"), None).unwrap(),
            ));
            Self {
                _dir: dir,
                writer,
                store: std::cell::RefCell::new(None),
            }
        }

        /// Keeps the first header's store access for the life of the case.
        fn keep(&self, access: stellar_agent_test_support::keyring_mock::DefaultStoreGuard) {
            let _ = self.store.borrow_mut().get_or_insert(access);
        }

        /// A Soroban intent authorization over the `transfer` invocation
        /// under [`NONCE`] and [`EXPIRATION_LEDGER`], valid at [`NOW`].
        fn soroban(&self) -> MainnetSorobanIntentAuthorization {
            let (authorization, access) = fixtures::soroban_approval(
                fixtures::claim_target(self._dir.path(), "fixture"),
                &self.writer,
                &invocation("transfer"),
                NONCE,
                EXPIRATION_LEDGER,
                NOW,
            );
            self.keep(access);
            authorization
        }

        fn minted_soroban(&self) -> MainnetSorobanIntentAuthorization {
            stellar_agent_test_support::keyring_mock::install().unwrap();
            let mut auth = self.soroban();
            fixtures::mint_header(&mut auth.header, &auth.payload.binding, &[]);
            auth
        }

        /// A transaction authorization over the fixture's unsigned
        /// mainnet envelope, after `edit`.
        fn transaction(
            &self,
            edit: impl FnOnce(
                &mut crate::mainnet::authorization::Header<crate::Mainnet>,
                &mut DomainBinding,
            ),
        ) -> MainnetTxSignAuthorization {
            let envelope = fixtures::unsigned_envelope();
            let facts = VerifiedTipFacts {
                segment_start_hash: [0; 32],
                entry_count: 0,
                tip_hash: [0; 32],
                log_path_sha256: [5; 32],
                anchor_covers_tip: true,
                entry_tags_in_force: true,
            };
            let (mut header, access) = fixtures::approval_header(
                fixtures::claim_target(self._dir.path(), "fixture"),
                "fixture",
                None,
                &self.writer,
                facts,
                NOW,
            );
            self.keep(access);
            let mut binding = fixtures::tx_binding(envelope.envelope_xdr(), envelope.tx_hash_hex());
            edit(&mut header, &mut binding);
            fixtures::tx_authorization(header, binding)
        }
    }

    fn agent() -> [u8; 32] {
        fixtures::public_key(SIGNER_SEED)
    }

    fn account_of(key: [u8; 32]) -> ScAddress {
        ScAddress::Account(stellar_xdr::AccountId(
            stellar_xdr::PublicKey::PublicKeyTypeEd25519(Uint256(key)),
        ))
    }

    /// A mainnet Soroban preimage of `version`, bound to `address` when
    /// it is of type 10.
    fn mainnet_preimage(
        version: AuthCredentialsVersion,
        address: &ScAddress,
        nonce: i64,
        expiration_ledger: u32,
        function: &str,
    ) -> HashIdPreimage {
        build_auth_preimage(
            version,
            network_id(MAINNET_PASSPHRASE),
            nonce,
            expiration_ledger,
            address,
            invocation(function),
        )
    }

    /// The preimage the case's Soroban authorization covers.
    fn approved(version: AuthCredentialsVersion) -> HashIdPreimage {
        mainnet_preimage(
            version,
            &account_of(agent()),
            NONCE,
            EXPIRATION_LEDGER,
            "transfer",
        )
    }

    fn soroban_refusal(result: Result<MainnetSorobanAuthPayload, AuthorizedPayloadError>) -> P {
        match result {
            Err(AuthorizedPayloadError::Refused(MainnetAuthorizationError::Refused(p))) => p,
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    fn unsigned_mainnet_envelope() -> TransactionEnvelope {
        TransactionEnvelope::from_xdr_base64(
            fixtures::unsigned_envelope().envelope_xdr(),
            Limits::none(),
        )
        .unwrap()
    }

    /// The mainnet transaction payload is the transaction hash the
    /// authorization binds.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn the_mainnet_transaction_payload_is_the_bound_hash() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let _clock = set_now_ms_for_test(NOW);
        let case = Case::new();
        let payload = TxSigningPayload::authorized(
            &unsigned_mainnet_envelope(),
            &case.transaction(|_, _| {}),
        )
        .unwrap();
        assert_eq!(
            bytes_to_hex(payload.as_bytes()),
            fixtures::unsigned_envelope().tx_hash_hex()
        );
    }

    /// An authorization for another transaction hash builds no payload.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn another_transaction_hash_is_refused() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let _clock = set_now_ms_for_test(NOW);
        let case = Case::new();
        let authorization = case.transaction(|_, binding| {
            if let DomainBinding::Transaction { tx_hash, .. } = binding {
                *tx_hash = [0x99; 32];
            }
        });
        assert!(matches!(
            TxSigningPayload::authorized(&unsigned_mainnet_envelope(), &authorization),
            Err(AuthorizedPathError::Refused(P::TxHash))
        ));
    }

    /// An authorization bound to a chain other than mainnet builds no
    /// payload.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn a_non_mainnet_authorization_is_refused() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let _clock = set_now_ms_for_test(NOW);
        let case = Case::new();
        let authorization = case.transaction(|header, _| header.chain = Caip2::Testnet);
        assert!(matches!(
            TxSigningPayload::authorized(&unsigned_mainnet_envelope(), &authorization),
            Err(AuthorizedPathError::Refused(P::ChainNotMainnet))
        ));
    }

    /// A fee bump is a domain of its own and builds no transaction
    /// payload under a transaction authorization.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn a_fee_bump_is_refused_under_a_transaction_authorization() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let _clock = set_now_ms_for_test(NOW);
        let case = Case::new();
        assert!(matches!(
            TxSigningPayload::authorized(&kat_fee_bump_envelope(), &case.transaction(|_, _| {})),
            Err(AuthorizedPathError::Refused(P::BindingMismatch))
        ));
    }

    /// The approved preimage, of either type, yields a payload whose one
    /// signing call claims first with no separate `public_key` read, then signs
    /// once, returns a signature over `SHA-256` of the preimage's XDR, and
    /// hands back the signed intent of the same authorization.
    #[tokio::test]
    #[serial(mainnet_clock)]
    #[serial]
    async fn the_approved_preimage_signs_once_and_yields_the_signed_intent() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let _clock = set_now_ms_for_test(NOW);
        for version in [AuthCredentialsVersion::V1, AuthCredentialsVersion::V2] {
            let case = Case::new();
            let authorization = case.minted_soroban();
            let id = authorization.id();
            let preimage = approved(version);
            let payload = SorobanAuthPayload::authorized(
                &preimage,
                MainnetConsumer::X402Create,
                &agent(),
                authorization,
            )
            .unwrap();
            let signer = CountingSigner::new(SIGNER_SEED);
            let (signature, signed) = payload.sign(&signer).await.unwrap();

            assert_eq!(signer.public_key_calls(), 0, "{version:?}");
            assert_eq!(signer.sign_calls(), 1, "{version:?}");
            assert!(signed.id() == id, "{version:?}");
            let hash: [u8; 32] = Sha256::digest(preimage.to_xdr(Limits::none()).unwrap()).into();
            assert!(
                signature_verifies(&agent(), &hash, &signature),
                "{version:?}"
            );
        }
    }

    /// A preimage the authorization does not name builds no payload:
    /// another invocation, nonce, expiration ledger, network, consumer, or
    /// preimage type.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn a_preimage_the_authorization_does_not_name_is_refused() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let _clock = set_now_ms_for_test(NOW);
        let case = Case::new();
        let agent_account = account_of(agent());
        let refuse = |preimage: HashIdPreimage, consumer| {
            soroban_refusal(SorobanAuthPayload::authorized(
                &preimage,
                consumer,
                &agent(),
                case.soroban(),
            ))
        };
        for version in [AuthCredentialsVersion::V1, AuthCredentialsVersion::V2] {
            assert_eq!(
                refuse(
                    mainnet_preimage(
                        version,
                        &agent_account,
                        NONCE,
                        EXPIRATION_LEDGER,
                        "transfer_from"
                    ),
                    MainnetConsumer::X402Create,
                ),
                P::IntentDigest
            );
            assert_eq!(
                refuse(
                    mainnet_preimage(
                        version,
                        &agent_account,
                        NONCE + 1,
                        EXPIRATION_LEDGER,
                        "transfer"
                    ),
                    MainnetConsumer::X402Create,
                ),
                P::EntryNonce
            );
            assert_eq!(
                refuse(
                    mainnet_preimage(
                        version,
                        &agent_account,
                        NONCE,
                        EXPIRATION_LEDGER + 1,
                        "transfer"
                    ),
                    MainnetConsumer::X402Create,
                ),
                P::EntryExpiration
            );
            assert_eq!(
                refuse(approved(version), MainnetConsumer::X402Authenticated),
                P::ConsumerMismatch
            );
            assert_eq!(
                refuse(
                    soroban_preimage(version, TESTNET_PASSPHRASE, &agent_account),
                    MainnetConsumer::X402Create,
                ),
                P::ChainNotMainnet
            );
        }
        assert_eq!(
            refuse(
                contract_id_preimage(MAINNET_PASSPHRASE),
                MainnetConsumer::X402Create
            ),
            P::BindingMismatch
        );
    }

    /// A type 10 preimage bound to another address than the
    /// authorization's signer is refused before the expected signer is
    /// compared, so a mismatch of both reports the address.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn a_preimage_bound_to_another_address_is_refused_first() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let _clock = set_now_ms_for_test(NOW);
        let case = Case::new();
        let other = fixtures::public_key(OTHER_SEED);
        for expected_signer in [agent(), other] {
            assert_eq!(
                soroban_refusal(SorobanAuthPayload::authorized(
                    &mainnet_preimage(
                        AuthCredentialsVersion::V2,
                        &account_of(other),
                        NONCE,
                        EXPIRATION_LEDGER,
                        "transfer",
                    ),
                    MainnetConsumer::X402Create,
                    &expected_signer,
                    case.soroban(),
                )),
                P::PreimageAddress
            );
        }
    }

    /// An expected signer other than the authorization's builds no
    /// payload.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn another_expected_signer_is_refused() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let _clock = set_now_ms_for_test(NOW);
        let case = Case::new();
        for version in [AuthCredentialsVersion::V1, AuthCredentialsVersion::V2] {
            assert_eq!(
                soroban_refusal(SorobanAuthPayload::authorized(
                    &approved(version),
                    MainnetConsumer::X402Create,
                    &fixtures::public_key(OTHER_SEED),
                    case.soroban(),
                )),
                P::SignerKeyMismatch,
                "{version:?}"
            );
        }
    }

    /// The constructor decides freshness on the mainnet clock: the same
    /// call is accepted at the issue time, refused before it and at the
    /// expiry, and fails when the clock cannot be read.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn the_constructor_reads_the_mainnet_clock() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let case = Case::new();
        let build = || {
            SorobanAuthPayload::authorized(
                &approved(AuthCredentialsVersion::V1),
                MainnetConsumer::X402Create,
                &agent(),
                case.soroban(),
            )
        };
        let clock = set_now_ms_for_test(NOW);
        build().unwrap();
        clock.set(NOW - 1);
        assert_eq!(soroban_refusal(build()), P::NotYetValid);
        clock.set(NOW + TTL_MS);
        assert_eq!(soroban_refusal(build()), P::Expired);
        drop(clock);

        let _failing = set_clock_error_for_test();
        match build() {
            Err(AuthorizedPayloadError::Wallet(error)) => {
                assert_eq!(error.code(), "wallet.clock_error");
            }
            other => panic!("expected the clock error, got {other:?}"),
        }
    }

    /// The signing call claims first with no separate `public_key` read on
    /// `signer`, then hands the bound payload to `signer`: a signer backed by
    /// another key refuses at the terminal binding check while the durable
    /// record stays Claimed.
    #[tokio::test]
    #[serial(mainnet_clock)]
    #[serial]
    async fn the_signing_call_refuses_another_signer_key() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let f = fixtures::LedgerFixture::new("wrong-soroban-signer", NOW);
        let auth = f.mint_soroban(&invocation("transfer"), NONCE, EXPIRATION_LEDGER, 70);
        let id = auth.id();
        let payload = SorobanAuthPayload::authorized(
            &approved(AuthCredentialsVersion::V1),
            MainnetConsumer::X402Create,
            &agent(),
            auth,
        )
        .unwrap();
        let signer = CountingSigner::new(OTHER_SEED);
        let (warnings, _guard) =
            stellar_agent_test_support::WarningCapture::capture(Some("stellar_agent_network"));
        let result = payload.sign(&signer).await;
        assert!(
            matches!(
                &result,
                Err(AuthorizedPayloadError::Wallet(error))
                    if error.code() == "network.mainnet_authorization_refused"
            ),
            "expected terminal signer key refusal, got {result:?}"
        );
        assert_eq!(
            crate::signing::test_doubles::refused_preconditions(&warnings),
            ["signer_key_mismatch"]
        );
        assert_eq!(signer.public_key_calls(), 0);
        assert_eq!(signer.sign_calls(), 1);
        f.assert_claimed_holds(id, 70);

        // A FeePayer-role Soroban authorization refuses SignerRoleMismatch before claim with 0 calls.
        let f_role = fixtures::LedgerFixture::new("wrong-soroban-role", NOW);
        let mut wrong_role =
            f_role.mint_soroban(&invocation("transfer"), NONCE + 1, EXPIRATION_LEDGER, 10);
        wrong_role.header.signer.role = SignerRole::FeePayer;
        let role_id = wrong_role.id();
        let role_preimage = mainnet_preimage(
            AuthCredentialsVersion::V1,
            &account_of(agent()),
            NONCE + 1,
            EXPIRATION_LEDGER,
            "transfer",
        );
        let role_payload = SorobanAuthPayload::authorized(
            &role_preimage,
            MainnetConsumer::X402Create,
            &agent(),
            wrong_role,
        )
        .unwrap();
        let role_signer = CountingSigner::new(SIGNER_SEED);
        assert!(matches!(
            role_payload.sign(&role_signer).await,
            Err(AuthorizedPayloadError::Refused(
                MainnetAuthorizationError::Refused(P::SignerRoleMismatch)
            ))
        ));
        assert_eq!(role_signer.key_accesses(), 0);
        assert!(f_role.is_open(role_id));
    }

    struct ForwardingSigner {
        target: crate::signing::SoftwareSigningKey,
        signature: Mutex<Option<[u8; 64]>>,
    }

    #[async_trait::async_trait]
    impl Signer for ForwardingSigner {
        async fn public_key(&self) -> Result<stellar_strkey::ed25519::PublicKey, WalletError> {
            Ok(stellar_strkey::ed25519::PublicKey(agent()))
        }

        async fn sign_soroban_address_auth_payload(
            &self,
            payload: &SorobanAuthPayload,
        ) -> Result<[u8; 64], WalletError> {
            let signature = self
                .target
                .sign_soroban_address_auth_payload(payload)
                .await?;
            *self.signature.lock().unwrap() = Some(signature);
            Ok(signature)
        }

        async fn sign_tx_payload(
            &self,
            payload: &TxSigningPayload,
        ) -> Result<[u8; 64], WalletError> {
            let signature = self.target.sign_tx_payload(payload).await?;
            *self.signature.lock().unwrap() = Some(signature);
            Ok(signature)
        }

        async fn sign_auth_digest(
            &self,
            _: &SmartAccountAuthDigest,
        ) -> Result<[u8; 64], WalletError> {
            panic!("unexpected smart-account signing")
        }

        async fn sign_message(&self, _: &MessagePayload) -> Result<[u8; 64], WalletError> {
            panic!("unexpected message signing")
        }

        async fn sign_webauthn_assertion(
            &self,
            _: &SmartAccountAuthDigest,
            _: &[u8],
        ) -> Result<crate::signing::WebAuthnAssertion, WalletError> {
            panic!("unexpected WebAuthn signing")
        }
    }

    /// A transaction callback forwards only to the authorization's signer key.
    #[tokio::test]
    #[serial(mainnet_clock)]
    #[serial]
    async fn forwarding_a_mainnet_transaction_checks_the_software_key() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let _clock = set_now_ms_for_test(NOW);
        for seed in [OTHER_SEED, SIGNER_SEED] {
            let case = Case::new();
            stellar_agent_test_support::keyring_mock::install().unwrap();
            let mut auth = case.transaction(|_, _| {});
            fixtures::mint_header(&mut auth.header, &auth.payload.binding, &[]);
            let signer = ForwardingSigner {
                target: crate::signing::SoftwareSigningKey::new_from_bytes(seed),
                signature: Mutex::new(None),
            };
            let result = crate::signing::envelope_signing::authorized_signature(
                fixtures::unsigned_envelope().envelope_xdr(),
                &signer,
                MAINNET_PASSPHRASE,
                MainnetConsumer::CliPay,
                &auth,
            )
            .await;
            if seed == OTHER_SEED {
                assert!(
                    matches!(result, Err(AuthorizedPathError::Wallet(ref error))
                    if error.code() == "network.mainnet_authorization_refused"),
                    "{result:?}"
                );
                assert!(signer.signature.lock().unwrap().is_none());
            } else {
                result.unwrap();
                let expected = crate::signing::SoftwareSigningKey::new_from_bytes(SIGNER_SEED)
                    .sign_raw(
                        &envelope_hash(&unsigned_mainnet_envelope(), MAINNET_PASSPHRASE).unwrap(),
                    );
                assert_eq!(*signer.signature.lock().unwrap(), Some(expected));
            }
        }
    }

    /// The trusted target checks the authorization's signer binding even
    /// when the callback reports the authorized key itself.
    #[tokio::test]
    #[serial(mainnet_clock)]
    #[serial]
    async fn forwarding_a_mainnet_payload_to_another_software_key_is_refused() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let _clock = set_now_ms_for_test(NOW);
        for version in [AuthCredentialsVersion::V1, AuthCredentialsVersion::V2] {
            let case = Case::new();
            let payload = SorobanAuthPayload::authorized(
                &approved(version),
                MainnetConsumer::X402Create,
                &agent(),
                case.minted_soroban(),
            )
            .unwrap();
            let signer = ForwardingSigner {
                target: crate::signing::SoftwareSigningKey::new_from_bytes(OTHER_SEED),
                signature: Mutex::new(None),
            };
            match payload.sign(&signer).await {
                Err(AuthorizedPayloadError::Wallet(error)) => {
                    assert_eq!(error.code(), "network.mainnet_authorization_refused");
                }
                other => panic!("expected the trusted signer's key refusal, got {other:?}"),
            }
            assert!(signer.signature.lock().unwrap().is_none());
        }
    }

    /// Forwarding within the callback to the authorized key returns the
    /// same signature as the consuming wrapper.
    #[tokio::test]
    #[serial(mainnet_clock)]
    #[serial]
    async fn forwarding_a_mainnet_payload_to_the_same_software_key_matches() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let _clock = set_now_ms_for_test(NOW);
        for version in [AuthCredentialsVersion::V1, AuthCredentialsVersion::V2] {
            let case = Case::new();
            let preimage = approved(version);
            let payload = SorobanAuthPayload::authorized(
                &preimage,
                MainnetConsumer::X402Create,
                &agent(),
                case.minted_soroban(),
            )
            .unwrap();
            let signer = ForwardingSigner {
                target: crate::signing::SoftwareSigningKey::new_from_bytes(SIGNER_SEED),
                signature: Mutex::new(None),
            };
            let (signature, _) = payload.sign(&signer).await.unwrap();
            let expected = crate::signing::SoftwareSigningKey::new_from_bytes(SIGNER_SEED)
                .sign_raw(&preimage_hash(&preimage).unwrap());
            assert_eq!(signature, expected);
            assert!(signature_verifies(
                &agent(),
                &preimage_hash(&preimage).unwrap(),
                &signature
            ));
        }
    }

    /// A payload held until expiry refuses before the signing callback.
    #[tokio::test]
    #[serial(mainnet_clock)]
    #[serial]
    async fn the_signing_call_rechecks_freshness_on_the_mainnet_clock() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let clock = set_now_ms_for_test(NOW);
        let case = Case::new();
        let payload = SorobanAuthPayload::authorized(
            &approved(AuthCredentialsVersion::V1),
            MainnetConsumer::X402Create,
            &agent(),
            case.soroban(),
        )
        .unwrap();
        clock.set(NOW + TTL_MS);
        let signer = CountingSigner::new(SIGNER_SEED);
        assert!(matches!(
            payload.sign(&signer).await,
            Err(AuthorizedPayloadError::Refused(
                MainnetAuthorizationError::Refused(P::Expired)
            ))
        ));
        assert_eq!(signer.public_key_calls(), 0);
        assert_eq!(signer.sign_calls(), 0);
    }

    #[tokio::test]
    #[serial(mainnet_clock)]
    #[serial]
    async fn an_invalidated_soroban_payload_never_reaches_the_signer() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let f = fixtures::LedgerFixture::new("invalidated-soroban", NOW);
        let auth = f.mint_soroban(&invocation("transfer"), NONCE, EXPIRATION_LEDGER, 70);
        let id = auth.id();
        let payload = SorobanAuthPayload::authorized(
            &approved(AuthCredentialsVersion::V1),
            MainnetConsumer::X402Create,
            &agent(),
            auth,
        )
        .unwrap();
        crate::mainnet::resolve::invalidate_unconsumed(
            &f.window,
            &f.context(),
            id,
            crate::mainnet::resolve::InvalidationStage::SignRefused,
        )
        .unwrap();
        let signer = CountingSigner::new(SIGNER_SEED);
        assert!(matches!(
            payload.sign(&signer).await,
            Err(AuthorizedPayloadError::Refused(
                MainnetAuthorizationError::Refused(P::NotOpen)
            ))
        ));
        assert_eq!(signer.sign_calls(), 0);
    }

    #[tokio::test]
    #[serial(mainnet_clock)]
    #[serial]
    async fn a_soroban_claim_that_fails_to_persist_never_reaches_the_signer() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let f = fixtures::LedgerFixture::new("unpersisted-soroban", NOW);
        let auth = f.mint_soroban(&invocation("transfer"), NONCE, EXPIRATION_LEDGER, 70);
        let id = auth.id();
        let payload = SorobanAuthPayload::authorized(
            &approved(AuthCredentialsVersion::V1),
            MainnetConsumer::X402Create,
            &agent(),
            auth,
        )
        .unwrap();
        let signer = CountingSigner::new(SIGNER_SEED);
        let armed = crate::policy_state::store::fail_store_writes();
        assert!(matches!(
            payload.sign(&signer).await,
            Err(AuthorizedPayloadError::Refused(
                MainnetAuthorizationError::Refused(P::StoreUnavailable)
            ))
        ));
        drop(armed);
        assert_eq!(signer.public_key_calls(), 0);
        assert_eq!(signer.sign_calls(), 0);
        assert!(f.is_open(id));
    }

    #[tokio::test]
    #[serial(mainnet_clock)]
    #[serial]
    async fn a_late_soroban_signature_is_discarded() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let f = fixtures::LedgerFixture::new("late-soroban", NOW);
        let auth = f.mint_soroban(&invocation("transfer"), NONCE, EXPIRATION_LEDGER, 70);
        let id = auth.id();
        let signer = CountingSigner::advancing_clock_to(SIGNER_SEED, auth.expires_at_ms());
        let payload = SorobanAuthPayload::authorized(
            &approved(AuthCredentialsVersion::V1),
            MainnetConsumer::X402Create,
            &agent(),
            auth,
        )
        .unwrap();
        assert!(matches!(
            payload.sign(&signer).await,
            Err(AuthorizedPayloadError::Refused(
                MainnetAuthorizationError::Refused(P::Expired)
            ))
        ));
        assert_eq!(signer.sign_calls(), 1);
        f.assert_claimed_holds(id, 70);
    }

    /// A signature that does not verify under the authorization's signer
    /// is refused after the one signing call.
    #[tokio::test]
    #[serial(mainnet_clock)]
    #[serial]
    async fn a_signature_that_does_not_verify_is_refused() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let _clock = set_now_ms_for_test(NOW);
        let case = Case::new();
        let payload = SorobanAuthPayload::authorized(
            &approved(AuthCredentialsVersion::V1),
            MainnetConsumer::X402Create,
            &agent(),
            case.minted_soroban(),
        )
        .unwrap();
        let signer = CountingSigner::corrupting(SIGNER_SEED);
        match payload.sign(&signer).await {
            Err(AuthorizedPayloadError::Refused(MainnetAuthorizationError::Refused(
                P::SignatureInvalid,
            ))) => {}
            other => panic!("expected the signature refusal, got {other:?}"),
        }
        assert_eq!(signer.sign_calls(), 1);
    }

    /// A foreign preimage network or a corrupted stored chain refuses with
    /// `ChainNotMainnet` before reading the clock, before comparing a type-10
    /// address, and before comparing the expected signer.
    #[test]
    #[serial(keyring)]
    #[serial(mainnet_clock)]
    #[serial]
    fn mainnet_soroban_chain_refusal_precedes_clock() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let case = Case::new();
        let agent_key = agent();
        let agent_account = account_of(agent_key);
        let other_key = fixtures::public_key(OTHER_SEED);
        let other_account = account_of(other_key);

        let foreign_v1 = soroban_preimage(
            AuthCredentialsVersion::V1,
            TESTNET_PASSPHRASE,
            &agent_account,
        );
        let foreign_v2 = soroban_preimage(
            AuthCredentialsVersion::V2,
            TESTNET_PASSPHRASE,
            &agent_account,
        );
        let foreign_v2_bad_addr = soroban_preimage(
            AuthCredentialsVersion::V2,
            TESTNET_PASSPHRASE,
            &other_account,
        );
        let unknown_v2 = soroban_preimage(
            AuthCredentialsVersion::V2,
            "Standalone Network ; February 2017",
            &agent_account,
        );
        let valid_v1 = approved(AuthCredentialsVersion::V1);
        let valid_v2 = approved(AuthCredentialsVersion::V2);
        let valid_v2_bad_addr = mainnet_preimage(
            AuthCredentialsVersion::V2,
            &other_account,
            NONCE,
            EXPIRATION_LEDGER,
            "transfer",
        );

        let auth_foreign_v1 = case.soroban();
        let auth_foreign_v2 = case.soroban();
        let auth_foreign_v2_all_bad = case.soroban();
        let auth_unknown_v2 = case.soroban();
        let mut auth_corrupt_v1 = case.soroban();
        auth_corrupt_v1.header.chain = Caip2::Testnet;
        let mut auth_corrupt_v2 = case.soroban();
        auth_corrupt_v2.header.chain = Caip2::Testnet;
        let mut auth_corrupt_v2_all_bad = case.soroban();
        auth_corrupt_v2_all_bad.header.chain = Caip2::Testnet;
        let auth_bad_addr = case.soroban();
        let auth_bad_key = case.soroban();
        let auth_clock_only = case.soroban();

        let _failing = set_clock_error_for_test();

        assert_eq!(
            soroban_refusal(SorobanAuthPayload::authorized(
                &foreign_v1,
                MainnetConsumer::X402Create,
                &agent_key,
                auth_foreign_v1,
            )),
            P::ChainNotMainnet,
            "foreign network V1 must refuse ChainNotMainnet before clock"
        );
        assert_eq!(
            soroban_refusal(SorobanAuthPayload::authorized(
                &foreign_v2,
                MainnetConsumer::X402Create,
                &agent_key,
                auth_foreign_v2,
            )),
            P::ChainNotMainnet,
            "foreign network V2 must refuse ChainNotMainnet before clock"
        );
        assert_eq!(
            soroban_refusal(SorobanAuthPayload::authorized(
                &foreign_v2_bad_addr,
                MainnetConsumer::X402Create,
                &other_key,
                auth_foreign_v2_all_bad,
            )),
            P::ChainNotMainnet,
            "foreign network must precede bad address, bad key, and failing clock"
        );
        assert_eq!(
            soroban_refusal(SorobanAuthPayload::authorized(
                &unknown_v2,
                MainnetConsumer::X402Create,
                &agent_key,
                auth_unknown_v2,
            )),
            P::ChainNotMainnet,
            "unknown network must refuse ChainNotMainnet before clock"
        );
        assert_eq!(
            soroban_refusal(SorobanAuthPayload::authorized(
                &valid_v1,
                MainnetConsumer::X402Create,
                &agent_key,
                auth_corrupt_v1,
            )),
            P::ChainNotMainnet,
            "corrupted stored chain V1 must refuse ChainNotMainnet before clock"
        );
        assert_eq!(
            soroban_refusal(SorobanAuthPayload::authorized(
                &valid_v2,
                MainnetConsumer::X402Create,
                &agent_key,
                auth_corrupt_v2,
            )),
            P::ChainNotMainnet,
            "corrupted stored chain V2 must refuse ChainNotMainnet before clock"
        );
        assert_eq!(
            soroban_refusal(SorobanAuthPayload::authorized(
                &valid_v2_bad_addr,
                MainnetConsumer::X402Create,
                &other_key,
                auth_corrupt_v2_all_bad,
            )),
            P::ChainNotMainnet,
            "corrupted stored chain must precede bad address, bad key, and failing clock"
        );
        assert_eq!(
            soroban_refusal(SorobanAuthPayload::authorized(
                &valid_v2_bad_addr,
                MainnetConsumer::X402Create,
                &other_key,
                auth_bad_addr,
            )),
            P::PreimageAddress,
            "with valid network and chain, bad address must precede bad key and failing clock"
        );
        assert_eq!(
            soroban_refusal(SorobanAuthPayload::authorized(
                &valid_v2,
                MainnetConsumer::X402Create,
                &other_key,
                auth_bad_key,
            )),
            P::SignerKeyMismatch,
            "with valid network, chain, and address, bad key must precede failing clock"
        );
        match SorobanAuthPayload::authorized(
            &valid_v2,
            MainnetConsumer::X402Create,
            &agent_key,
            auth_clock_only,
        ) {
            Err(AuthorizedPayloadError::Wallet(error)) => {
                assert_eq!(error.code(), "wallet.clock_error");
            }
            other => panic!("expected wallet.clock_error, got {other:?}"),
        }
    }

    /// Frozen independent SEP-23 hash of `fixtures::unsigned_envelope()` at `NOW`.
    const FROZEN_MAINNET_TX: &str =
        "6db15a4a49460cecfd888de8c33260d5380e93bcf0e38c2e1be4d32c5e747558";
    /// Frozen independent Soroban type-9 hash of `approved(V1)` on Mainnet.
    const FROZEN_MAINNET_SOROBAN_V1: &str =
        "338a66724d286cc1cd2d3fb862c8505554e5adec7cd531a82f2bc5648e4177be";
    /// Frozen independent Soroban type-10 hash of `approved(V2)` on Mainnet.
    const FROZEN_MAINNET_SOROBAN_V2: &str =
        "6f335b8531f9a8496a9ba92718df22a130304a019d10c8c26ae21d9d19726570";

    /// Mainnet alias inference, chain-named redacted `Debug`, retained signer
    /// metadata, and frozen literal transfer hashes stay intact with
    /// `mainnet-write` enabled.
    #[tokio::test]
    #[serial(keyring)]
    #[serial(mainnet_clock)]
    #[serial]
    async fn mainnet_payload_alias_debug_and_fixed_bytes() {
        use ed25519_dalek::{Signature as DalekSignature, VerifyingKey};

        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let _clock = set_now_ms_for_test(NOW);
        let agent_key = agent();

        // Mainnet authorized classic transfer matches frozen literal.
        let tx_case = Case::new();
        let tx_payload = TxSigningPayload::authorized(
            &unsigned_mainnet_envelope(),
            &tx_case.transaction(|_, _| {}),
        )
        .unwrap();
        assert_eq!(bytes_to_hex(tx_payload.as_bytes()), FROZEN_MAINNET_TX);
        assert_eq!(
            bytes_to_hex(tx_payload.as_bytes()),
            fixtures::unsigned_envelope().tx_hash_hex()
        );

        // Mainnet authorized Soroban V1 and V2 match alias inference, frozen
        // literals, retained signer binding, redacted Mainnet Debug, and
        // signature verification against literal digest bytes.
        let verifying = VerifyingKey::from_bytes(&agent_key).unwrap();
        for (version, frozen_hex) in [
            (AuthCredentialsVersion::V1, FROZEN_MAINNET_SOROBAN_V1),
            (AuthCredentialsVersion::V2, FROZEN_MAINNET_SOROBAN_V2),
        ] {
            let case = Case::new();
            let auth = case.minted_soroban();
            let expected_auth_debug = format!("{auth:?}");
            let payload: MainnetSorobanAuthPayload = SorobanAuthPayload::authorized(
                &approved(version),
                MainnetConsumer::X402Create,
                &agent_key,
                auth,
            )
            .unwrap();
            let as_generic: AuthorizedSorobanAuthPayload<Mainnet> = payload;
            assert_eq!(
                bytes_to_hex(as_generic.payload.as_bytes()),
                frozen_hex,
                "{version:?}"
            );
            assert_eq!(
                as_generic.payload.binding.map(|b| b.signer),
                Some(agent_key),
                "{version:?}"
            );

            let dbg = format!("{as_generic:?}");
            assert_eq!(
                dbg,
                format!("MainnetSorobanAuthPayload {{ authorization: {expected_auth_debug}, .. }}")
            );
            assert!(dbg.starts_with(
                "MainnetSorobanAuthPayload { authorization: MainnetSorobanIntentAuthorization { "
            ));
            assert!(!dbg.contains("TestnetSorobanAuthPayload"));
            assert!(!dbg.contains(frozen_hex));
            let digest_bytes = stellar_agent_core::hex::decode_hex32(frozen_hex).unwrap();
            assert!(!dbg.contains(&format!("{digest_bytes:?}")));
            assert!(!dbg.contains(&bytes_to_hex(&agent_key)));
            assert!(!dbg.contains(&format!("{agent_key:?}")));

            let signer = CountingSigner::new(SIGNER_SEED);
            let (sig, _) = as_generic.sign(&signer).await.unwrap();
            verifying
                .verify_strict(&digest_bytes, &DalekSignature::from_bytes(&sig))
                .unwrap();
            assert_eq!(signer.public_key_calls(), 0);
            assert_eq!(signer.sign_calls(), 1);
        }
    }
}
