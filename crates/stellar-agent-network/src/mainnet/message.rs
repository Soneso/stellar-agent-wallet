//! The SEP-10 message domain: the facts a challenge signing proposes, the
//! receipt of a consumed message authorization, and the checks that bind a
//! challenge to that receipt before the ephemeral key signs it.
//!
//! Checked message use follows three steps on its actual chain: mint the bound
//! record, consume it durably, and validate the prepared challenge against the
//! receipt. The public authorized SEP-10 route remains Mainnet-only.
//! The message resolver mints a zero-value [`super::AuthorizationDomain::Message`]
//! record over [`MessageFacts`]; the consume makes that record durably used
//! and returns a [`MessageUseReceipt`]; and
//! [`check_challenge_against_receipt`] compares the challenge the SEP-10
//! client prepared with the facts the receipt holds. Every binding comparison
//! lives here, so the SEP-10 signing point compares nothing itself.
//!
//! [`check_client_account`] also runs before the mint, so a challenge issued
//! for another account never spends an approval.
//!
//! `MessageUseReceipt<Testnet>` can be produced and checked in both builds.
//! Mainnet receipt construction requires `mainnet-write` through the checked
//! Mainnet context.

use super::refusal::require;
use super::{
    AuthorizationId, MainnetAuthorizationError, MainnetConsumer, MainnetPrecondition as P,
    MessageDomain,
};
use crate::{CheckedChain, Mainnet};

/// The facts of one SEP-10 challenge signing, as the SEP-10 client proposes
/// them.
///
/// Plain data, not a proof: the signing point checks them against the
/// challenge it prepared and validated before it signs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageFacts {
    /// The home domain, the web authentication domain, and the server key.
    pub domain: MessageDomain,
    /// SHA-256 of the challenge's `TransactionSignaturePayload` XDR: the hash
    /// the ephemeral key signs.
    pub content_digest: [u8; 32],
    /// The ephemeral key that signs the challenge.
    pub ephemeral_public_key: [u8; 32],
}

/// What the signing point knows about the challenge it is about to sign.
#[derive(Debug)]
pub struct ChallengeFacts<'a> {
    /// SHA-256 of the passphrase under which the challenge and its server
    /// signature were validated.
    pub validated_network_id: [u8; 32],
    /// SHA-256 of the passphrase the challenge is signed for.
    pub completion_network_id: [u8; 32],
    /// The message the signature covers.
    pub message: &'a MessageFacts,
    /// The challenge's client account, as the challenge names it.
    pub client_account: &'a str,
}

/// Proof that a message authorization was consumed: the record is durably
/// used, and the receipt holds every fact it bound.
///
/// Checked message consumption constructs one. The receipt owns the
/// authorization's audit lease, which it releases when it drops. It derives
/// nothing, so it cannot be copied into a second signing.
///
/// ```compile_fail,E0277
/// use stellar_agent_network::mainnet::message::MessageUseReceipt;
/// fn requires_clone<T: Clone>() {}
/// requires_clone::<MessageUseReceipt>();
/// ```
pub struct MessageUseReceipt<C: CheckedChain = Mainnet>(ConsumedMessage<C>);

/// The consumed authorization and the message facts its binding held.
struct ConsumedMessage<C: CheckedChain> {
    inner: super::authorization::Authorization<C, super::authorization::MessageSign>,
    facts: MessageFacts,
}

impl<C: CheckedChain> MessageUseReceipt<C> {
    /// The receipt of the consumed authorization `inner`, whose message
    /// binding held `facts`.
    pub(in crate::mainnet) fn new(
        inner: super::authorization::Authorization<C, super::authorization::MessageSign>,
        facts: MessageFacts,
    ) -> Self {
        Self(ConsumedMessage { inner, facts })
    }

    /// Checks the retained profile, checked chain and claim store before a continuation.
    pub(in crate::mainnet) fn check_owner(
        &self,
        context: &crate::CheckedWriteContext<C>,
        store: &crate::policy_state::PersistedWindowStore,
    ) -> Result<(), MainnetAuthorizationError> {
        let header = self.header();
        header.check_profile(context.profile_name())?;
        header.check_chain(context.chain())?;
        header.check_store(store)
    }

    #[cfg(test)]
    pub(crate) fn into_chain_marker(self) -> C {
        self.0.inner.header.chain_marker
    }

    /// The identity of the consumed authorization record.
    #[must_use]
    pub fn id(&self) -> AuthorizationId {
        self.0.inner.header.id
    }

    /// The home domain the consumed authorization bound.
    #[must_use]
    pub fn home_domain(&self) -> &str {
        self.0.facts.domain.home_domain.as_str()
    }

    /// The content digest the consumed authorization bound.
    #[cfg(any(test, feature = "test-helpers"))]
    #[must_use]
    pub fn content_digest(&self) -> [u8; 32] {
        self.0.facts.content_digest
    }

    /// The ephemeral key the consumed authorization bound.
    #[cfg(any(test, feature = "test-helpers"))]
    #[must_use]
    pub fn ephemeral_public_key(&self) -> [u8; 32] {
        self.0.facts.ephemeral_public_key
    }

    /// The consumed authorization's header, whose profile, chain and claim store
    /// an authenticated payment compares through [`Self::check_owner`].
    pub(in crate::mainnet) fn header(&self) -> &super::authorization::Header<C> {
        &self.0.inner.header
    }
}

impl<C: CheckedChain> std::fmt::Debug for MessageUseReceipt<C> {
    /// The domain, an identity prefix, and the home domain; nothing else.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MessageUseReceipt")
            .field("domain", &self.0.inner.header.domain)
            .field("id", &self.0.inner.header.id)
            .field("home_domain", &self.home_domain())
            .finish_non_exhaustive()
    }
}

/// Requires `client_account` to be the G-strkey of `ephemeral_public_key`.
///
/// A SEP-10 challenge names the account it authenticates; the ephemeral key
/// may sign only a challenge for its own account.
///
/// # Errors
///
/// [`MainnetAuthorizationError::Refused`] with
/// [`MainnetPrecondition::MessageClientAccount`](super::MainnetPrecondition::MessageClientAccount)
/// for a muxed account, any other strkey kind, a string that does not
/// decode, and the account of another key.
pub fn check_client_account(
    client_account: &str,
    ephemeral_public_key: &[u8; 32],
) -> Result<(), MainnetAuthorizationError> {
    let account = stellar_strkey::ed25519::PublicKey::from_string(client_account)
        .map_err(|_| MainnetAuthorizationError::Refused(P::MessageClientAccount))?;
    require(account.0 == *ephemeral_public_key, P::MessageClientAccount)
}

/// The signer fact digest of an ephemeral SEP-10 key: the key and the
/// [`super::SignerRole::Sep10Ephemeral`] role tag.
///
/// It differs from an enrolled signer's digest by its role tag and by the
/// absence of a keyring coordinate, because the key has none.
pub(in crate::mainnet) fn ephemeral_signer_fact(public_key: [u8; 32]) -> [u8; 32] {
    use super::digest::{FACT_LABEL_SIGNER, FactDigest};
    let mut digest = FactDigest::new(FACT_LABEL_SIGNER);
    digest
        .fixed(&public_key)
        .tag(super::SignerRole::Sep10Ephemeral.tag());
    digest.finish()
}

/// Requires the challenge about to be signed to be the one the receipt's
/// consumed authorization bound.
///
/// The checks run in this order, each refusing on its own:
///
/// 1. Both network IDs and the retained header chain match the checked chain.
///    Mainnet disagreement returns `ChainNotMainnet`; other disagreement returns
///    `ChainMismatch`.
/// 2. `consumer` is the bound consumer.
/// 3. The original authority ceiling, approval decision time and
///    `issued_at <= now_ms < expires_at` hold.
/// 4. The bound content digest and ephemeral key are the message's
///    ([`MainnetPrecondition::MessageUseMismatch`]).
/// 5. The bound home domain, web authentication domain, and server key are
///    the message's.
/// 6. The challenge's client account is the ephemeral account
///    ([`MainnetPrecondition::MessageClientAccount`]).
///
/// The header's chain is the checked chain bound at mint. Its signer is the
/// ephemeral key in the SEP-10 role, which check 4 compares through the binding.
/// This borrowed predicate neither signs nor consumes another durable use.
/// Profile isolation is checked at production, consumption and continuation.
///
/// [`MainnetPrecondition::ChainNotMainnet`]: super::MainnetPrecondition::ChainNotMainnet
/// [`MainnetPrecondition::MessageUseMismatch`]: super::MainnetPrecondition::MessageUseMismatch
/// [`MainnetPrecondition::MessageClientAccount`]: super::MainnetPrecondition::MessageClientAccount
///
/// # Errors
///
/// [`MainnetAuthorizationError::Refused`] naming the first failed check.
pub fn check_challenge_against_receipt<C: CheckedChain>(
    receipt: &MessageUseReceipt<C>,
    consumer: MainnetConsumer,
    challenge: &ChallengeFacts<'_>,
    now_ms: u64,
) -> Result<(), MainnetAuthorizationError> {
    use sha2::{Digest as _, Sha256};
    let expected: [u8; 32] = Sha256::digest(C::CHAIN.network_passphrase().as_bytes()).into();
    let mismatch = if C::CHAIN.is_mainnet() {
        P::ChainNotMainnet
    } else {
        P::ChainMismatch
    };
    require(
        challenge.validated_network_id == expected && challenge.completion_network_id == expected,
        mismatch,
    )?;
    let header = &receipt.0.inner.header;
    header.check_chain(C::CHAIN)?;
    header.check_consumer(consumer)?;
    header.check_not_expired(now_ms)?;
    let bound = &receipt.0.facts;
    let message = challenge.message;
    require(
        bound.content_digest == message.content_digest
            && bound.ephemeral_public_key == message.ephemeral_public_key,
        P::MessageUseMismatch,
    )?;
    super::authorization::check_message_domain(
        &bound.domain,
        &bound.content_digest,
        &message.domain,
        &message.content_digest,
    )?;
    check_client_account(challenge.client_account, &message.ephemeral_public_key)
}

#[cfg(test)]
pub(super) mod tests {
    #![allow(clippy::unwrap_used, reason = "test assertions")]
    use super::*;

    #[test]
    #[serial_test::serial]
    fn message_representation_retains_invalid_domain_and_lease() {
        use crate::mainnet::authorization::tests::typed_header::{assemble, inputs};
        use crate::mainnet::authorization::{Authorization, MessageSignInner};
        inputs(|context, store, request, minted, audit, present| {
            let weak = std::sync::Arc::downgrade(audit.writer());
            let before = weak.strong_count();
            let header = assemble(context, store, request, minted, audit, present).unwrap();
            let facts = MessageFacts {
                domain: MessageDomain {
                    home_domain: "merchant.example".into(),
                    web_auth_domain: "auth.example".into(),
                    server_key: [71; 32],
                },
                content_digest: [72; 32],
                ephemeral_public_key: [73; 32],
            };
            let receipt = MessageUseReceipt(ConsumedMessage {
                inner: Authorization {
                    header,
                    payload: MessageSignInner {
                        binding: crate::policy_state::DomainBinding::Message {
                            domain: facts.domain.clone(),
                            content_digest: facts.content_digest,
                            ephemeral_public_key: facts.ephemeral_public_key,
                        },
                    },
                },
                facts: facts.clone(),
            });
            assert_eq!(receipt.id(), AuthorizationId::from_bytes([51; 32]));
            assert_eq!(receipt.home_domain(), facts.domain.home_domain);
            assert_eq!(receipt.content_digest(), facts.content_digest);
            assert_eq!(receipt.ephemeral_public_key(), facts.ephemeral_public_key);
            assert_eq!(
                format!("{receipt:?}"),
                format!(
                    "MessageUseReceipt {{ domain: Soroban, id: {:?}, home_domain: \"merchant.example\", .. }}",
                    AuthorizationId::from_bytes([51; 32])
                )
            );
            assert_eq!(
                weak.strong_count(),
                before,
                "moves retain exactly one audit lease"
            );
            drop(receipt);
            assert_eq!(
                weak.strong_count(),
                before - 1,
                "one final drop releases one lease"
            );
        });
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    async fn message_challenge_rejects_a_corrupted_header_chain() {
        use crate::mainnet::resolve::soroban_tests::Payment;
        use sha2::{Digest as _, Sha256};
        let p = Payment::new("message-header-chain", MainnetConsumer::X402Authenticated).await;
        let mut receipt = p.receipt.unwrap();
        receipt.0.inner.header.chain = stellar_agent_core::profile::caip2::Caip2::Mainnet;
        let network =
            Sha256::digest(stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE.as_bytes())
                .into();
        let facts = Payment::message_facts(receipt.home_domain());
        for consumer in [
            MainnetConsumer::X402Authenticated,
            MainnetConsumer::X402Create,
        ] {
            assert_eq!(
                check_challenge_against_receipt(
                    &receipt,
                    consumer,
                    &ChallengeFacts {
                        validated_network_id: network,
                        completion_network_id: network,
                        message: &facts,
                        client_account: &account(facts.ephemeral_public_key),
                    },
                    p.now
                ),
                Err(MainnetAuthorizationError::Refused(P::ChainMismatch))
            );
        }
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    async fn message_receipt_corruption_refuses_before_soroban_effects() {
        use crate::mainnet::resolve::{resolve_soroban_intent, soroban_tests::Payment};
        use stellar_agent_core::profile::caip2::Caip2;
        for (case, expected) in [
            ("profile", P::ProfileMismatch),
            ("chain", P::ChainMismatch),
            ("profile-chain", P::ProfileMismatch),
            ("chain-store", P::ChainMismatch),
            ("home", P::ApprovalSubjectMismatch),
        ] {
            let mut p = Payment::new(
                &format!("receipt-corrupt-{case}"),
                MainnetConsumer::X402Authenticated,
            )
            .await;
            let mut receipt = p.receipt.take().unwrap();
            if case.starts_with("profile") {
                receipt.0.inner.header.profile = "foreign".to_owned();
            }
            if case.contains("chain") {
                receipt.0.inner.header.chain = Caip2::Mainnet;
            }
            if case == "home" {
                receipt.0.facts.domain.home_domain = "other.example.com".to_owned();
            }
            let before = p.bytes();
            let probes = p.methods().await.len();
            let intent = p.intent_for(&p.root);
            let authority = p.authority();
            let other = crate::policy_state::PersistedWindowStore::at_path(
                p.store.path().with_extension("foreign"),
            );
            let mut request = p.request(&intent, &authority);
            if case == "chain-store" {
                request.store = &other;
            }
            request.authenticated = Some(&receipt);
            let result = resolve_soroban_intent(request).await;
            assert!(
                matches!(result, Err(MainnetAuthorizationError::Refused(actual)) if actual == expected),
                "{case}: {result:?}"
            );
            if case != "home" {
                assert_eq!(p.methods().await.len(), probes, "{case}");
            }
            assert_eq!(p.bytes(), before, "{case}");
            p.reopened_open();
            assert_eq!(p.bytes(), before, "{case}");
            assert!(!other.path().exists());
        }
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    async fn message_challenge_retains_authority_and_decision_time() {
        use crate::mainnet::resolve::soroban_tests::{Authority, Payment};
        use crate::policy_state::approvals::{
            ConsentEvidenceEnforcementGuard, lifecycle_tests::advance_floor,
        };
        use sha2::{Digest as _, Sha256};
        use stellar_agent_core::{approval::witness::ApprovedKind, profile::caip2::Caip2};
        for kind in [Authority::Policy, Authority::Approval] {
            let p = Payment::unconsumed(&format!("message-lifetime-{kind:?}"), kind).await;
            let mut receipt = p.message_receipt();
            let facts = Payment::message_facts("anchor.example.com");
            let client = account(facts.ephemeral_public_key);
            let network = Sha256::digest(Caip2::Testnet.network_passphrase().as_bytes()).into();
            let challenge = ChallengeFacts {
                validated_network_id: network,
                completion_network_id: network,
                message: &facts,
                client_account: &client,
            };
            let check = |receipt: &MessageUseReceipt<crate::Testnet>, at| {
                check_challenge_against_receipt(
                    receipt,
                    MainnetConsumer::X402Authenticated,
                    &challenge,
                    at,
                )
            };
            let end = receipt.0.inner.header.expires_at_ms;
            receipt.0.inner.header.expires_at_ms =
                receipt.0.inner.header.authority.expires_at_ms() + 1;
            assert_eq!(
                check(&receipt, p.now - 1),
                Err(MainnetAuthorizationError::Refused(P::LifetimeInvalid))
            );
            receipt.0.inner.header.expires_at_ms = end;
            assert_eq!(check(&receipt, p.now), Ok(()));
            receipt
                .0
                .inner
                .header
                .audit
                .writer()
                .lock()
                .unwrap()
                .initialize_consent_evidence()
                .unwrap();
            let _enabled =
                ConsentEvidenceEnforcementGuard::new(p.f.name(), ApprovedKind::X402Payment);
            advance_floor(p.f.profile(), p.f.name(), end - 1);
            assert_eq!(check(&receipt, p.now), Ok(()));
            advance_floor(p.f.profile(), p.f.name(), end);
            let expected = if kind == Authority::Approval {
                Err(MainnetAuthorizationError::Refused(P::Expired))
            } else {
                Ok(())
            };
            assert_eq!(check(&receipt, p.now), expected);
        }
    }

    fn account(key: [u8; 32]) -> String {
        stellar_strkey::ed25519::PublicKey(key)
            .to_string()
            .as_str()
            .to_owned()
    }

    fn muxed(key: [u8; 32]) -> String {
        stellar_strkey::ed25519::MuxedAccount {
            ed25519: key,
            id: 7,
        }
        .to_string()
        .as_str()
        .to_owned()
    }

    /// The equal G-address passes; another key's address, a muxed address of
    /// the same key, and a string that is no strkey refuse.
    #[test]
    fn the_client_account_must_be_the_ephemeral_account() {
        let key = [0xe1; 32];
        assert_eq!(check_client_account(&account(key), &key), Ok(()));
        for other in [account([0xe2; 32]), muxed(key), "not a strkey".to_owned()] {
            assert_eq!(
                check_client_account(&other, &key),
                Err(MainnetAuthorizationError::Refused(P::MessageClientAccount)),
                "{other}"
            );
        }
    }

    /// The ephemeral signer fact is the key under the SEP-10 role tag, so it
    /// differs from the agent signer's fact over the same key.
    #[test]
    fn the_ephemeral_signer_fact_names_the_key_and_the_sep10_role() {
        use super::super::digest::{FACT_LABEL_SIGNER, FactDigest};
        let key = [0xe1; 32];
        let fact = |tag: u8| {
            let mut digest = FactDigest::new(FACT_LABEL_SIGNER);
            digest.fixed(&key).tag(tag);
            digest.finish()
        };
        assert_eq!(ephemeral_signer_fact(key), fact(3));
        assert_ne!(
            ephemeral_signer_fact(key),
            fact(super::super::SignerRole::AgentSigner.tag())
        );
        assert_ne!(
            ephemeral_signer_fact(key),
            ephemeral_signer_fact([0xe2; 32])
        );
    }

    #[cfg(feature = "mainnet-write")]
    fn network_id(passphrase: &str) -> [u8; 32] {
        use sha2::{Digest as _, Sha256};
        Sha256::digest(passphrase.as_bytes()).into()
    }

    /// Checks a challenge that differs from the receipt's bound one in the
    /// way `case` names, against a real receipt the resolver and the consume
    /// produced.
    #[cfg(feature = "mainnet-write")]
    fn challenge_case(case: &str) -> Result<(), MainnetAuthorizationError> {
        use super::super::fixtures::{
            MESSAGE_HOME_DOMAIN, message_facts, x402_fixture, x402_intent, x402_root,
        };
        use stellar_agent_core::profile::caip2::{MAINNET_PASSPHRASE, TESTNET_PASSPHRASE};
        let f = x402_fixture();
        let root = x402_root(&f);
        let key = [0xe1; 32];
        let bound = message_facts([1; 32], key);
        if case == "soroban_header_chain" {
            let approval = f.x402_approval(&root, Some(MESSAGE_HOME_DOMAIN), f.now);
            let mut receipt = f.message_receipt_for(&root, &bound, &approval);
            receipt.0.inner.header.chain = stellar_agent_core::profile::caip2::Caip2::Testnet;
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            return rt.block_on(async {
                use super::super::resolve::{SorobanIntentRequest, resolve_soroban_intent};
                use crate::policy_state::PersistedWindowStore;
                let server = f.server().await;
                let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
                let client = context.primary_client().unwrap();
                let intent = x402_intent(&root, MainnetConsumer::X402Authenticated);
                let authority = f.approval_authority(&approval);
                let before = std::fs::read(f.window.path()).unwrap();
                let other = PersistedWindowStore::at_path(f.dir.path().join("foreign-window"));
                let foreign_result = resolve_soroban_intent(SorobanIntentRequest {
                    context: &context,
                    intent: &intent,
                    nonce: 41,
                    signature_expiration_ledger: 1_060,
                    client: &client,
                    probe_deadline: std::time::Duration::from_secs(1),
                    witness: None,
                    signer: &f.signer,
                    policy: &f.policy,
                    enablement: &f.enablement,
                    authority: &authority,
                    audit: f.audit(),
                    store: &other,
                    authenticated: Some(&receipt),
                    operation: f.link_of(&authority),
                })
                .await;
                assert!(
                    matches!(
                        foreign_result,
                        Err(MainnetAuthorizationError::Refused(P::ChainNotMainnet))
                    ),
                    "chain precedes store: {foreign_result:?}"
                );
                assert!(server.received_requests().await.unwrap().is_empty());
                assert!(!other.path().exists());

                let result = resolve_soroban_intent(SorobanIntentRequest {
                    context: &context,
                    intent: &intent,
                    nonce: 41,
                    signature_expiration_ledger: 1_060,
                    client: &client,
                    probe_deadline: std::time::Duration::from_secs(1),
                    witness: None,
                    signer: &f.signer,
                    policy: &f.policy,
                    enablement: &f.enablement,
                    authority: &authority,
                    audit: f.audit(),
                    store: &f.window,
                    authenticated: Some(&receipt),
                    operation: f.link_of(&authority),
                })
                .await;
                assert!(server.received_requests().await.unwrap().is_empty());
                assert_eq!(std::fs::read(f.window.path()).unwrap(), before);
                let reopened = PersistedWindowStore::at_path(f.window.path().to_path_buf());
                reopened
                    .open_authorizations(f.context.profile(), f.now)
                    .unwrap();
                assert_eq!(std::fs::read(reopened.path()).unwrap(), before);
                result.map(|_| ())
            });
        }
        let mut receipt = f.message_receipt(&root, &bound);
        let mut message = bound.clone();
        let mut validated_network_id = network_id(MAINNET_PASSPHRASE);
        let mut completion_network_id = network_id(MAINNET_PASSPHRASE);
        let mut consumer = MainnetConsumer::X402Authenticated;
        let mut now_ms = f.now;
        let mut client_account = account(key);
        match case {
            "accept" => {}
            "header_chain" => {
                receipt.0.inner.header.chain = stellar_agent_core::profile::caip2::Caip2::Testnet
            }
            "testnet_validated" => validated_network_id = network_id(TESTNET_PASSPHRASE),
            "testnet_completion" => completion_network_id = network_id(TESTNET_PASSPHRASE),
            "consumer" => consumer = MainnetConsumer::X402Create,
            "before_issue" => now_ms = receipt.0.inner.header.issued_at_ms - 1,
            "at_expiry" => now_ms = receipt.0.inner.header.expires_at_ms,
            "content" => message.content_digest = [2; 32],
            "key" => {
                message.ephemeral_public_key = [0xe2; 32];
                client_account = account([0xe2; 32]);
            }
            "home_domain" => message.domain.home_domain = "other.example.com".to_owned(),
            "web_auth_domain" => {
                message.domain.web_auth_domain = "other.anchor.example.com".to_owned();
            }
            "server_key" => message.domain.server_key = [0x5f; 32],
            "client_other" => client_account = account([0xe2; 32]),
            "client_muxed" => client_account = muxed(key),
            other => unreachable!("{other}"),
        }
        check_challenge_against_receipt(
            &receipt,
            consumer,
            &ChallengeFacts {
                validated_network_id,
                completion_network_id,
                message: &message,
                client_account: &client_account,
            },
            now_ms,
        )
    }

    macro_rules! challenge_case {
        ($name:ident, $case:literal, $expected:ident) => {
            #[cfg(feature = "mainnet-write")]
            #[test]
            #[serial_test::serial(mainnet_clock)]
            #[serial_test::serial]
            fn $name() {
                assert_eq!(
                    challenge_case($case),
                    Err(MainnetAuthorizationError::Refused(P::$expected))
                );
            }
        };
    }

    #[cfg(feature = "mainnet-write")]
    #[test]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    fn the_challenge_of_the_receipt_passes() {
        assert_eq!(challenge_case("accept"), Ok(()));
    }

    challenge_case!(
        a_challenge_with_a_corrupted_header_chain_refuses,
        "header_chain",
        ChainNotMainnet
    );
    challenge_case!(
        a_receipt_with_a_corrupted_header_chain_refuses_soroban_intent,
        "soroban_header_chain",
        ChainNotMainnet
    );
    challenge_case!(
        a_challenge_validated_under_testnet_refuses,
        "testnet_validated",
        ChainNotMainnet
    );
    challenge_case!(
        a_challenge_completed_for_testnet_refuses,
        "testnet_completion",
        ChainNotMainnet
    );
    challenge_case!(
        a_challenge_for_another_consumer_refuses,
        "consumer",
        ConsumerMismatch
    );
    challenge_case!(
        a_challenge_before_the_issue_refuses,
        "before_issue",
        NotYetValid
    );
    challenge_case!(a_challenge_at_the_expiry_refuses, "at_expiry", Expired);
    challenge_case!(
        a_challenge_of_other_content_refuses,
        "content",
        MessageUseMismatch
    );
    challenge_case!(
        a_challenge_for_another_key_refuses,
        "key",
        MessageUseMismatch
    );
    challenge_case!(
        a_challenge_for_another_home_domain_refuses,
        "home_domain",
        MessageHomeDomain
    );
    challenge_case!(
        a_challenge_for_another_web_auth_domain_refuses,
        "web_auth_domain",
        MessageWebAuthDomain
    );
    challenge_case!(
        a_challenge_for_another_server_key_refuses,
        "server_key",
        MessageServerKey
    );
    challenge_case!(
        a_challenge_for_another_account_refuses,
        "client_other",
        MessageClientAccount
    );
    challenge_case!(
        a_challenge_for_a_muxed_account_refuses,
        "client_muxed",
        MessageClientAccount
    );

    /// The receipt prints its domain, an identity prefix and its home
    /// domain; no key, no digest and no other bound fact.
    #[cfg(feature = "mainnet-write")]
    #[test]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    fn the_receipt_prints_no_key_and_no_digest() {
        use super::super::fixtures::{MESSAGE_HOME_DOMAIN, message_facts, x402_fixture, x402_root};
        use stellar_agent_core::hex::encode;
        let f = x402_fixture();
        let root = x402_root(&f);
        let key = [0xe1; 32];
        let content = [0xc4; 32];
        let facts = message_facts(content, key);
        let receipt = f.message_receipt(&root, &facts);
        let printed = format!("{receipt:?}");
        assert_eq!(
            printed,
            format!(
                "MessageUseReceipt {{ domain: Message, id: {:?}, home_domain: {MESSAGE_HOME_DOMAIN:?}, .. }}",
                receipt.id()
            )
        );
        for hidden in [
            encode(&key),
            account(key),
            format!("{key:?}"),
            encode(&content),
            format!("{content:?}"),
            encode(&facts.domain.server_key),
            facts.domain.web_auth_domain.clone(),
        ] {
            assert!(!printed.contains(&hidden), "{printed} holds {hidden}");
        }
    }
}
