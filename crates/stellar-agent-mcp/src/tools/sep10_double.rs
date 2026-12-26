//! A SEP-10 server for the authenticated x402 payment tests.
//!
//! It serves a challenge for the requested account under the passphrase of
//! its network and verifies the posted signature with its own payload hash
//! before it answers a JWT.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "test-only fixture construction"
)]

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use ed25519_dalek::{Signer as _, SigningKey};
use sha2::Digest as _;
use stellar_agent_core::profile::caip2::{MAINNET_PASSPHRASE, TESTNET_PASSPHRASE};
use stellar_agent_core::protocol_consts::MAX_TRANSACTION_OPERATIONS;
use stellar_xdr::{
    BytesM, DataValue, DecoratedSignature, Hash, Limits, ManageDataOp, Memo, MuxedAccount,
    Operation, OperationBody, Preconditions, ReadXdr as _, SequenceNumber, SignatureHint, String64,
    StringM, TimeBounds, TimePoint, Transaction, TransactionEnvelope, TransactionExt,
    TransactionSignaturePayload, TransactionSignaturePayloadTaggedTransaction,
    TransactionV1Envelope, Uint256, VecM, WriteXdr as _,
};

use crate::server::WalletServer;
use crate::tools::common::tests::{WallClockSlot, fixture_wall_clock, wall_clock_secs};

pub(crate) const HOME: &str = "anchor.example.com";
/// The host of the web auth endpoint the identity transport points at.
pub(crate) const WEB_AUTH_DOMAIN: &str = "127.0.0.1";

pub(crate) fn server_key() -> SigningKey {
    SigningKey::from_bytes(&[0x11; 32])
}

pub(crate) fn strkey(key: [u8; 32]) -> String {
    stellar_strkey::ed25519::PublicKey(key)
        .to_string()
        .to_string()
}

/// The SHA-256 of the `TransactionSignaturePayload` XDR of `tx` under
/// `passphrase`.
fn transaction_payload_hash(tx: &Transaction, passphrase: &str) -> [u8; 32] {
    let payload = TransactionSignaturePayload {
        network_id: Hash(sha2::Sha256::digest(passphrase.as_bytes()).into()),
        tagged_transaction: TransactionSignaturePayloadTaggedTransaction::Tx(tx.clone()),
    };
    sha2::Sha256::digest(payload.to_xdr(Limits::none()).unwrap()).into()
}

fn v1_envelope(envelope: &str) -> TransactionV1Envelope {
    let TransactionEnvelope::Tx(v1) =
        TransactionEnvelope::from_xdr_base64(envelope, Limits::none()).unwrap()
    else {
        panic!("the challenge is a V1 envelope");
    };
    v1
}

/// The payload hash of the V1 envelope `envelope` under `passphrase`,
/// computed without the SEP-10 crate.
pub(crate) fn envelope_payload_hash(envelope: &str, passphrase: &str) -> [u8; 32] {
    transaction_payload_hash(&v1_envelope(envelope).tx, passphrase)
}

/// The lifetime that SEP-10 recommends for a challenge.
const CHALLENGE_LIFETIME_SECS: u64 = 900;

/// How long before its fetch a challenge becomes valid. A test can set the
/// clock back by less than this and still log in.
pub(crate) const CHALLENGE_VALID_BEFORE_SECS: u64 = 60;

/// A challenge for `client_key` under `passphrase`, dated at `now` in Unix
/// seconds, that expires after `lifetime_secs`, signed by the server key and by
/// `extra_signatures` further keys with other hints.
fn challenge_xdr(
    client_key: [u8; 32],
    passphrase: &str,
    lifetime_secs: u64,
    extra_signatures: usize,
    now: u64,
) -> String {
    use base64::Engine as _;
    let server = server_key();
    let name = |text: &str| -> String64 {
        StringM::<64>::try_from(text.as_bytes().to_vec())
            .unwrap()
            .into()
    };
    let value = |bytes: &[u8]| DataValue(BytesM::<64>::try_from(bytes.to_vec()).unwrap());
    let server_account = MuxedAccount::Ed25519(Uint256(server.verifying_key().to_bytes()));
    let nonce = base64::engine::general_purpose::STANDARD.encode([0x55u8; 48]);
    let operations: VecM<Operation, MAX_TRANSACTION_OPERATIONS> = vec![
        Operation {
            source_account: Some(MuxedAccount::Ed25519(Uint256(client_key))),
            body: OperationBody::ManageData(ManageDataOp {
                data_name: name(&format!("{HOME} auth")),
                data_value: Some(value(nonce.as_bytes())),
            }),
        },
        Operation {
            source_account: Some(server_account.clone()),
            body: OperationBody::ManageData(ManageDataOp {
                data_name: name("web_auth_domain"),
                data_value: Some(value(WEB_AUTH_DOMAIN.as_bytes())),
            }),
        },
    ]
    .try_into()
    .unwrap();
    let tx = Transaction {
        source_account: server_account,
        fee: 100,
        seq_num: SequenceNumber(0),
        cond: Preconditions::Time(TimeBounds {
            min_time: TimePoint(now - CHALLENGE_VALID_BEFORE_SECS),
            max_time: TimePoint(now + lifetime_secs),
        }),
        memo: Memo::None,
        operations,
        ext: TransactionExt::V0,
    };
    let hash = transaction_payload_hash(&tx, passphrase);
    let hint = |key: &SigningKey| {
        SignatureHint(key.verifying_key().to_bytes()[28..32].try_into().unwrap())
    };
    let mut signatures = vec![DecoratedSignature {
        hint: hint(&server),
        signature: server.sign(&hash).to_bytes().to_vec().try_into().unwrap(),
    }];
    for index in 0..extra_signatures {
        let other = SigningKey::from_bytes(&[u8::try_from(index).unwrap() + 0x60; 32]);
        signatures.push(DecoratedSignature {
            hint: hint(&other),
            signature: other.sign(&hash).to_bytes().to_vec().try_into().unwrap(),
        });
    }
    TransactionEnvelope::Tx(TransactionV1Envelope {
        tx,
        signatures: signatures.try_into().unwrap(),
    })
    .to_xdr_base64(Limits::none())
    .unwrap()
}

/// One challenge the double served: the account the GET named and the
/// envelope it answered with.
#[derive(Clone)]
pub(crate) struct Served {
    pub(crate) account: String,
    pub(crate) envelope: String,
}

/// What the SEP-10 double answers, switched by a test, and what it saw.
#[derive(Default)]
pub(crate) struct Sep10Control {
    /// The server is on testnet: it builds challenges and verifies posts
    /// under the testnet passphrase.
    pub(crate) testnet: AtomicBool,
    /// Challenges name this account instead of the requested one.
    pub(crate) other_account: Mutex<Option<[u8; 32]>>,
    /// Challenges expire after this time instead of [`CHALLENGE_LIFETIME_SECS`].
    pub(crate) challenge_lifetime_secs: Mutex<Option<u64>>,
    /// Further decorated signatures beside the server's.
    pub(crate) extra_signatures: AtomicUsize,
    /// The POST answers 400 whatever it carries.
    pub(crate) post_fails: AtomicBool,
    /// The JWT names an account other than the served one.
    pub(crate) other_sub: AtomicBool,
    /// The JWT is expired.
    pub(crate) expired_token: AtomicBool,
    /// Runs once before the next POST is answered.
    pub(crate) on_post: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// Every challenge served, in order.
    pub(crate) served: Mutex<Vec<Served>>,
    /// The POSTs whose client signature verified.
    pub(crate) verified_posts: AtomicUsize,
    /// The clock that dates the challenges, which the RPC doubles read too.
    wall_clock: WallClockSlot,
    /// Every JWT answered.
    pub(crate) tokens: Mutex<Vec<String>>,
}

impl Sep10Control {
    fn passphrase(&self) -> &'static str {
        if self.testnet.load(Ordering::SeqCst) {
            TESTNET_PASSPHRASE
        } else {
            MAINNET_PASSPHRASE
        }
    }

    pub(crate) fn last_served(&self) -> Served {
        self.served.lock().unwrap().last().cloned().unwrap()
    }
}

struct ChallengeResponder(Arc<Sep10Control>);

impl wiremock::Respond for ChallengeResponder {
    fn respond(&self, request: &wiremock::Request) -> wiremock::ResponseTemplate {
        let account = request
            .url
            .query_pairs()
            .find(|(name, _)| name == "account")
            .map(|(_, value)| value.into_owned())
            .unwrap();
        let requested = stellar_strkey::ed25519::PublicKey::from_string(&account)
            .unwrap()
            .0;
        let client = self.0.other_account.lock().unwrap().unwrap_or(requested);
        let passphrase = self.0.passphrase();
        let envelope = challenge_xdr(
            client,
            passphrase,
            self.0
                .challenge_lifetime_secs
                .lock()
                .unwrap()
                .unwrap_or(CHALLENGE_LIFETIME_SECS),
            self.0.extra_signatures.load(Ordering::SeqCst),
            wall_clock_secs(&self.0.wall_clock),
        );
        self.0.served.lock().unwrap().push(Served {
            account,
            envelope: envelope.clone(),
        });
        wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "transaction": envelope,
            "network_passphrase": passphrase,
        }))
    }
}

/// Verifies the client signature of a posted challenge against the served
/// account over the payload hash of the posted transaction, and answers a
/// JWT for that account. Answers 400 for another signature, and for a
/// transaction other than the served one.
struct JwtResponder(Arc<Sep10Control>);

impl wiremock::Respond for JwtResponder {
    fn respond(&self, request: &wiremock::Request) -> wiremock::ResponseTemplate {
        use base64::Engine as _;
        if let Some(step) = self.0.on_post.lock().unwrap().take() {
            step();
        }
        if self.0.post_fails.load(Ordering::SeqCst) {
            return wiremock::ResponseTemplate::new(400);
        }
        let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
        let signed = body["transaction"].as_str().unwrap();
        let served = self.0.last_served();
        let key = stellar_strkey::ed25519::PublicKey::from_string(&served.account)
            .unwrap()
            .0;
        let v1 = v1_envelope(signed);
        if v1.tx != v1_envelope(&served.envelope).tx {
            return wiremock::ResponseTemplate::new(400);
        }
        let hash = envelope_payload_hash(signed, self.0.passphrase());
        let verifying = ed25519_dalek::VerifyingKey::from_bytes(&key).unwrap();
        let verified = v1.signatures.iter().any(|signature| {
            <[u8; 64]>::try_from(signature.signature.as_slice()).is_ok_and(|bytes| {
                verifying
                    .verify_strict(&hash, &ed25519_dalek::Signature::from_bytes(&bytes))
                    .is_ok()
            })
        });
        if !verified {
            return wiremock::ResponseTemplate::new(400);
        }
        self.0.verified_posts.fetch_add(1, Ordering::SeqCst);
        let sub = if self.0.other_sub.load(Ordering::SeqCst) {
            strkey([0x78; 32])
        } else {
            served.account
        };
        let claims = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
            serde_json::json!({
                "sub": sub,
                "iss": format!("https://{HOME}"),
                "iat": 0,
                "exp": if self.0.expired_token.load(Ordering::SeqCst) {
                    1_u64
                } else {
                    9_999_999_999
                },
            })
            .to_string(),
        );
        let token = format!("header.{claims}.sig");
        self.0.tokens.lock().unwrap().push(token.clone());
        wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({ "token": token }))
    }
}

/// A SEP-10 server for `HOME`: its stellar.toml names a web auth endpoint on
/// `HOME`, and the identity transport sends the SEP-10 requests here.
pub(crate) struct Sep10Double {
    pub(crate) server: wiremock::MockServer,
    pub(crate) control: Arc<Sep10Control>,
}

impl Sep10Double {
    pub(crate) async fn start() -> Self {
        use wiremock::Mock;
        use wiremock::matchers::{method, path};
        let server = wiremock::MockServer::start().await;
        let control = Arc::new(Sep10Control {
            wall_clock: fixture_wall_clock(),
            ..Sep10Control::default()
        });
        Mock::given(method("GET"))
            .and(path("/.well-known/stellar.toml"))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_string(format!(
                    "SIGNING_KEY = \"{}\"\nWEB_AUTH_ENDPOINT = \"https://{HOME}/auth\"\n",
                    strkey(server_key().verifying_key().to_bytes())
                )),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/auth"))
            .respond_with(ChallengeResponder(Arc::clone(&control)))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/auth"))
            .respond_with(JwtResponder(Arc::clone(&control)))
            .mount(&server)
            .await;
        Self { server, control }
    }

    pub(crate) fn endpoint(&self) -> String {
        format!("{}/auth", self.server.uri())
    }

    pub(crate) fn http() -> reqwest::Client {
        reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .build()
            .unwrap()
    }

    /// Requests a challenge for `account` and returns its transaction.
    pub(crate) async fn challenge(&self, account: &str) -> Transaction {
        let served: serde_json::Value = Self::http()
            .get(format!("{}?account={account}", self.endpoint()))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        v1_envelope(served["transaction"].as_str().unwrap()).tx
    }

    /// Points the server's authorized identity gate at this double.
    pub(crate) fn install(&self, server: &mut WalletServer) {
        server.set_x402_identity_transport_for_test(
            self.server.uri(),
            Self::http(),
            Some(self.endpoint()),
        );
    }

    pub(crate) async fn requests(&self) -> usize {
        self.server.received_requests().await.unwrap().len()
    }

    pub(crate) async fn posts(&self) -> usize {
        self.server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|request| request.method == wiremock::http::Method::POST)
            .count()
    }
}

/// A post whose transaction differs from the served one answers 400, under a
/// signature of the served transaction and under one of its own.
#[tokio::test]
async fn a_changed_challenge_is_refused() {
    let double = Sep10Double::start().await;
    let client = SigningKey::from_bytes(&[0x42; 32]);
    let account = strkey(client.verifying_key().to_bytes());
    let http = Sep10Double::http();
    let served = double.challenge(&account).await;
    let mut changed = served.clone();
    changed.fee += 1;
    for (posted, signed, status) in [
        (&changed, &served, 400),
        (&changed, &changed, 400),
        (&served, &served, 200),
    ] {
        let hash = transaction_payload_hash(signed, MAINNET_PASSPHRASE);
        let envelope = TransactionEnvelope::Tx(TransactionV1Envelope {
            tx: posted.clone(),
            signatures: vec![DecoratedSignature {
                hint: SignatureHint([0; 4]),
                signature: client.sign(&hash).to_bytes().to_vec().try_into().unwrap(),
            }]
            .try_into()
            .unwrap(),
        })
        .to_xdr_base64(Limits::none())
        .unwrap();
        let answer = http
            .post(double.endpoint())
            .json(&serde_json::json!({ "transaction": envelope }))
            .send()
            .await
            .unwrap();
        assert_eq!(answer.status().as_u16(), status);
    }
    assert_eq!(double.control.verified_posts.load(Ordering::SeqCst), 1);
}
