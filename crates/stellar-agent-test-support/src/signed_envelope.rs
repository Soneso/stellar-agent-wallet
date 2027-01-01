//! Transaction envelopes with real signatures, and the RPC answers that fit them.
//!
//! The wallet submits an envelope only when each signature belongs to a signer of
//! a source account and was made for the network of the endpoint. The builder
//! derives each source account from a seed, and it returns the `getLedgerEntries`
//! result that reports these accounts.
//!
//! The transaction hash is computed here, not with the wallet's own code, so a
//! test can check the wallet against it.

#![allow(
    clippy::panic,
    reason = "test-helper fixture constructors expose documented panic paths"
)]

use ed25519_dalek::{Signer as _, SigningKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use stellar_xdr::{
    AccountEntry, AccountEntryExt, AccountId, Asset, ClaimClaimableBalanceOp, ClaimableBalanceId,
    DecoratedSignature, FeeBumpTransaction, FeeBumpTransactionEnvelope, FeeBumpTransactionExt,
    FeeBumpTransactionInnerTx, Hash, InvokeHostFunctionOp, LedgerEntryData, LedgerKey,
    LedgerKeyAccount, Limits, Memo, MuxedAccount, Operation, OperationBody, PaymentOp,
    Preconditions, PublicKey, SequenceNumber, Signature, SignatureHint, Signer as XdrSigner,
    SignerKey, String32, Thresholds, Transaction, TransactionEnvelope, TransactionExt,
    TransactionSignaturePayload, TransactionSignaturePayloadTaggedTransaction,
    TransactionV1Envelope, Uint256, WriteXdr,
};

/// The passphrase of the Stellar testnet.
pub const TESTNET_PASSPHRASE: &str = "Test SDF Network ; September 2015";

/// The passphrase of the Stellar mainnet.
pub const MAINNET_PASSPHRASE: &str = "Public Global Stellar Network ; September 2015";

const DEFAULT_DESTINATION: &str = "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL";

const DEFAULT_AMOUNT_STROOPS: i64 = 1_000_000;

const DEFAULT_BALANCE_STROOPS: i64 = 100_000_000_000;

const FIXTURE_LEDGER_SEQ: u32 = 100;

/// The protocol version that the mocked endpoints report. The wallet supports it,
/// so a submission passes the protocol check without a warning.
pub(crate) const FIXTURE_PROTOCOL_VERSION: u32 = 29;

/// Returns the Ed25519 public key of a test seed.
#[must_use]
pub fn public_key_for_seed(seed: [u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(&seed).verifying_key().to_bytes()
}

/// Returns the `G...` address of a test seed.
#[must_use]
pub fn account_id_for_seed(seed: [u8; 32]) -> String {
    format!(
        "{}",
        stellar_strkey::ed25519::PublicKey(public_key_for_seed(seed))
    )
}

/// Returns a testnet transaction that gives a recipient 100 USD of a test issuer,
/// as the asset `USD:<issuer>` and the signed envelope in base64.
///
/// It opens the trustline of the recipient and pays into it. Both accounts have to
/// exist. The issuer pays the fee, and `issuer_sequence` has to be its next
/// sequence number.
///
/// # Panics
///
/// Panics if a value cannot be encoded.
#[must_use]
#[allow(clippy::unwrap_used, reason = "fixed test fixture XDR shapes")]
pub fn funded_issued_payment_envelope(
    recipient_seed: [u8; 32],
    issuer_seed: [u8; 32],
    issuer_sequence: i64,
) -> (String, String) {
    use stellar_xdr::{AlphaNum4, AssetCode4, ChangeTrustAsset, ChangeTrustOp};
    let recipient = public_key_for_seed(recipient_seed);
    let issuer = public_key_for_seed(issuer_seed);
    let credit = AlphaNum4 {
        asset_code: AssetCode4(*b"USD\0"),
        issuer: AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(issuer))),
    };
    let transaction = Transaction {
        source_account: MuxedAccount::Ed25519(Uint256(issuer)),
        fee: 200_000,
        seq_num: SequenceNumber(issuer_sequence),
        cond: Preconditions::None,
        memo: Memo::None,
        operations: vec![
            Operation {
                source_account: Some(MuxedAccount::Ed25519(Uint256(recipient))),
                body: OperationBody::ChangeTrust(ChangeTrustOp {
                    line: ChangeTrustAsset::CreditAlphanum4(credit.clone()),
                    limit: 10_000_000_000,
                }),
            },
            Operation {
                source_account: None,
                body: OperationBody::Payment(PaymentOp {
                    destination: MuxedAccount::Ed25519(Uint256(recipient)),
                    asset: Asset::CreditAlphanum4(credit),
                    amount: 1_000_000_000,
                }),
            },
        ]
        .try_into()
        .unwrap(),
        ext: TransactionExt::V0,
    };
    let hash = payload_hash(
        TESTNET_PASSPHRASE,
        &TransactionSignaturePayloadTaggedTransaction::Tx(transaction.clone()),
    );
    let signatures = [issuer_seed, recipient_seed].map(|seed| {
        let key = SigningKey::from_bytes(&seed);
        let bytes = key.verifying_key().to_bytes();
        DecoratedSignature {
            hint: SignatureHint(bytes[28..].try_into().unwrap()),
            signature: Signature(key.sign(&hash).to_bytes().to_vec().try_into().unwrap()),
        }
    });
    let envelope = TransactionEnvelope::Tx(TransactionV1Envelope {
        tx: transaction,
        signatures: signatures.to_vec().try_into().unwrap(),
    })
    .to_xdr_base64(Limits::none())
    .unwrap();
    (
        format!("USD:{}", account_id_for_seed(issuer_seed)),
        envelope,
    )
}

/// Returns the result of `getNetwork` for the network `passphrase`.
///
/// It reports a protocol version that the wallet supports without a warning.
#[must_use]
pub fn get_network_result(passphrase: &str) -> Value {
    json!({
        "friendbotUrl": "https://friendbot.stellar.org",
        "passphrase": passphrase,
        "protocolVersion": FIXTURE_PROTOCOL_VERSION
    })
}

/// Returns the result of `getLedgerEntries` for accounts without extra signers.
///
/// Use it for an envelope that was not built here and that each source account
/// signed with its own key.
///
/// # Panics
///
/// Panics if an account ID is not a valid `G...` address.
#[must_use]
pub fn ledger_entries_result_for(account_ids: &[&str]) -> Value {
    let accounts: Vec<LedgerAccount> = account_ids
        .iter()
        .map(|id| LedgerAccount::new(strkey_bytes(id)))
        .collect();
    ledger_entries_result(&accounts)
}

#[derive(Clone)]
struct SignatureSpec {
    seed: [u8; 32],
    passphrase: String,
    hint_override: Option<[u8; 4]>,
}

#[derive(Clone)]
struct LedgerAccount {
    key: [u8; 32],
    extra_signers: Vec<XdrSigner>,
    present: bool,
}

impl LedgerAccount {
    fn new(key: [u8; 32]) -> Self {
        Self {
            key,
            extra_signers: Vec::new(),
            present: true,
        }
    }
}

/// A signed envelope and the RPC answers that fit it.
#[derive(Clone, Debug)]
pub struct SignedTestEnvelope {
    source: String,
    source_seed: [u8; 32],
    sequence: i64,
    destination: String,
    envelope_xdr: String,
    tx_hash_hex: String,
    ledger_entries_result: Value,
    account_ids: Vec<String>,
}

impl SignedTestEnvelope {
    /// Returns a payment from the account of `seed`, with the defaults of
    /// [`SignedTestEnvelopeBuilder`].
    ///
    /// # Panics
    ///
    /// Panics if a value cannot be encoded.
    #[must_use]
    pub fn for_source(seed: [u8; 32]) -> Self {
        Self::builder(seed).build()
    }

    /// [`Self::for_source`] with the given sequence number.
    ///
    /// # Panics
    ///
    /// Panics if a value cannot be encoded.
    #[must_use]
    pub fn for_source_with_sequence(seed: [u8; 32], sequence: i64) -> Self {
        Self::builder(seed).sequence(sequence).build()
    }

    /// Starts a transaction from the account of `seed`.
    #[must_use]
    pub fn builder(seed: [u8; 32]) -> SignedTestEnvelopeBuilder {
        SignedTestEnvelopeBuilder::new(seed)
    }

    /// The `G...` address of the transaction source.
    #[must_use]
    pub fn source(&self) -> &str {
        &self.source
    }

    /// The seed of the transaction source.
    #[must_use]
    pub fn source_seed(&self) -> [u8; 32] {
        self.source_seed
    }

    /// The sequence number of the transaction.
    #[must_use]
    pub fn sequence(&self) -> i64 {
        self.sequence
    }

    /// The address that a payment goes to.
    ///
    /// It is no source account, so [`Self::ledger_entries_result`] does not report
    /// it. A flow that reads the destination needs an answer of its own. The
    /// value has no meaning when another operation replaced the payment.
    #[must_use]
    pub fn destination(&self) -> &str {
        &self.destination
    }

    /// The envelope as base64 XDR.
    #[must_use]
    pub fn envelope_xdr(&self) -> &str {
        &self.envelope_xdr
    }

    /// The transaction hash in lowercase hex, for the network of the builder.
    #[must_use]
    pub fn tx_hash_hex(&self) -> &str {
        &self.tx_hash_hex
    }

    /// The result of `getLedgerEntries` for the source accounts.
    ///
    /// It has the extra signers of the builder and leaves out the accounts that
    /// were marked absent. Each account reports sequence 1 and master weight 1.
    #[must_use]
    pub fn ledger_entries_result(&self) -> Value {
        self.ledger_entries_result.clone()
    }

    /// The `G...` address of each source account, including those marked absent.
    ///
    /// The order is transaction, operation, fee bump. An account that has several
    /// of these roles is listed once, at the first.
    #[must_use]
    pub fn account_ids(&self) -> &[String] {
        &self.account_ids
    }
}

/// Builds a [`SignedTestEnvelope`].
///
/// The default is a native payment on testnet with sequence number 1 and no time
/// bounds, which the source account signs.
///
/// Each account also reports sequence 1 on the ledger. A test that needs the next
/// valid number sets [`Self::sequence`] to 2.
pub struct SignedTestEnvelopeBuilder {
    source_seed: [u8; 32],
    sequence: i64,
    time_bounds: Option<(u64, u64)>,
    destination: [u8; 32],
    amount_stroops: i64,
    network_passphrase: String,
    operation_source: Option<[u8; 32]>,
    muxed_source_id: Option<u64>,
    muxed_destination_id: Option<u64>,
    claim_balance_id: Option<[u8; 32]>,
    invocation: Option<InvokeHostFunctionOp>,
    fee_bump_source: Option<[u8; 32]>,
    inner_signatures: Option<Vec<SignatureSpec>>,
    outer_signatures: Option<Vec<SignatureSpec>>,
    ledger_overrides: Vec<(String, LedgerAccountOverride)>,
}

#[derive(Clone)]
enum LedgerAccountOverride {
    AddSigner(XdrSigner),
    Absent,
}

impl SignedTestEnvelopeBuilder {
    fn new(source_seed: [u8; 32]) -> Self {
        Self {
            source_seed,
            sequence: 1,
            time_bounds: None,
            destination: strkey_bytes(DEFAULT_DESTINATION),
            amount_stroops: DEFAULT_AMOUNT_STROOPS,
            network_passphrase: TESTNET_PASSPHRASE.to_owned(),
            operation_source: None,
            muxed_source_id: None,
            muxed_destination_id: None,
            claim_balance_id: None,
            invocation: None,
            fee_bump_source: None,
            inner_signatures: None,
            outer_signatures: None,
            ledger_overrides: Vec::new(),
        }
    }

    /// Sets the sequence number of the transaction.
    #[must_use]
    pub fn sequence(mut self, sequence: i64) -> Self {
        self.sequence = sequence;
        self
    }

    /// Sets the earliest and the latest time in Unix seconds.
    #[must_use]
    pub fn time_bounds(mut self, min_time: u64, max_time: u64) -> Self {
        self.time_bounds = Some((min_time, max_time));
        self
    }

    /// Turns the transaction source into a muxed address (`M...`) with `id`.
    ///
    /// The account below it keeps the sequence number and the signers, so the
    /// ledger answer is unchanged.
    #[must_use]
    pub fn muxed_source_id(mut self, id: u64) -> Self {
        self.muxed_source_id = Some(id);
        self
    }

    /// Turns the payment destination into a muxed address (`M...`) with `id`.
    #[must_use]
    pub fn muxed_destination_id(mut self, id: u64) -> Self {
        self.muxed_destination_id = Some(id);
        self
    }

    /// Sets the payment amount in stroops.
    #[must_use]
    pub fn amount_stroops(mut self, amount_stroops: i64) -> Self {
        self.amount_stroops = amount_stroops;
        self
    }

    /// Sets the network of the transaction hash and of the default signatures.
    ///
    /// The signatures of [`Self::sign`] and [`Self::sign_outer`] have their own.
    #[must_use]
    pub fn network_passphrase(mut self, passphrase: &str) -> Self {
        self.network_passphrase = passphrase.to_owned();
        self
    }

    /// Gives the operation a source account of its own, which has to sign too.
    ///
    /// The default signature covers the transaction source alone. Add both
    /// signatures with [`Self::sign`].
    #[must_use]
    pub fn operation_source(mut self, seed: [u8; 32]) -> Self {
        self.operation_source = Some(seed);
        self
    }

    /// Replaces the payment by a claim of the claimable balance `balance_id`.
    ///
    /// A policy test of the claim tool needs it, because the policy decoder for
    /// `stellar_claim_commit` refuses a payment.
    #[must_use]
    pub fn claim_claimable_balance(mut self, balance_id: [u8; 32]) -> Self {
        self.claim_balance_id = Some(balance_id);
        self
    }

    /// Replaces the payment, and also a claim, by `invocation`. The envelope carries
    /// its authorization entries unchanged.
    #[must_use]
    pub fn invoke_host_function(mut self, invocation: InvokeHostFunctionOp) -> Self {
        self.invocation = Some(invocation);
        self
    }

    /// Wraps the transaction in a fee bump that the account of `seed` pays and
    /// signs.
    #[must_use]
    pub fn fee_bump(mut self, seed: [u8; 32]) -> Self {
        self.fee_bump_source = Some(seed);
        self
    }

    /// Adds a signature by `seed` for the network `passphrase`.
    ///
    /// The first call removes the default signature of the transaction source.
    #[must_use]
    pub fn sign(mut self, seed: [u8; 32], passphrase: &str) -> Self {
        self.inner_signatures
            .get_or_insert_with(Vec::new)
            .push(SignatureSpec {
                seed,
                passphrase: passphrase.to_owned(),
                hint_override: None,
            });
        self
    }

    /// Adds a signature as [`Self::sign`] does, but with a chosen `hint`.
    ///
    /// This lets the hint point to a signer other than the one that signed.
    #[must_use]
    pub fn sign_with_hint(mut self, seed: [u8; 32], passphrase: &str, hint: [u8; 4]) -> Self {
        self.inner_signatures
            .get_or_insert_with(Vec::new)
            .push(SignatureSpec {
                seed,
                passphrase: passphrase.to_owned(),
                hint_override: Some(hint),
            });
        self
    }

    /// Removes all signatures from the inner transaction.
    #[must_use]
    pub fn unsigned(mut self) -> Self {
        self.inner_signatures = Some(Vec::new());
        self
    }

    /// Adds a signature by `seed` to the fee bump.
    ///
    /// The first call removes the default signature of the fee source.
    ///
    /// # Panics
    ///
    /// Panics if [`Self::fee_bump`] was not called before.
    #[must_use]
    pub fn sign_outer(mut self, seed: [u8; 32], passphrase: &str) -> Self {
        assert!(
            self.fee_bump_source.is_some(),
            "sign_outer requires fee_bump to have been called first"
        );
        self.outer_signatures
            .get_or_insert_with(Vec::new)
            .push(SignatureSpec {
                seed,
                passphrase: passphrase.to_owned(),
                hint_override: None,
            });
        self
    }

    /// Removes all signatures from the fee bump. It has no effect without
    /// [`Self::fee_bump`].
    #[must_use]
    pub fn unsigned_outer(mut self) -> Self {
        self.outer_signatures = Some(Vec::new());
        self
    }

    /// Adds an Ed25519 signer of weight 1 to a source account on the ledger.
    #[must_use]
    pub fn ed25519_signer(mut self, account_id: &str, signer_seed: [u8; 32]) -> Self {
        let signer = XdrSigner {
            key: SignerKey::Ed25519(Uint256(public_key_for_seed(signer_seed))),
            weight: 1,
        };
        self.ledger_overrides.push((
            account_id.to_owned(),
            LedgerAccountOverride::AddSigner(signer),
        ));
        self
    }

    /// Adds a hash signer of weight 1 to a source account on the ledger.
    ///
    /// Such a signer has no Ed25519 key, so a signature that matches only its hint
    /// cannot be verified.
    #[must_use]
    pub fn hash_x_signer(mut self, account_id: &str, key: [u8; 32]) -> Self {
        let signer = XdrSigner {
            key: SignerKey::HashX(Uint256(key)),
            weight: 1,
        };
        self.ledger_overrides.push((
            account_id.to_owned(),
            LedgerAccountOverride::AddSigner(signer),
        ));
        self
    }

    /// Leaves a source account out of the ledger answer, as if it did not exist.
    #[must_use]
    pub fn absent_from_ledger(mut self, account_id: &str) -> Self {
        self.ledger_overrides
            .push((account_id.to_owned(), LedgerAccountOverride::Absent));
        self
    }

    /// Builds the envelope.
    ///
    /// # Panics
    ///
    /// Panics if an account whose ledger entry was changed is not a source account.
    /// It also panics if the transaction or the fee bump has more than 20
    /// signatures, or a reported account more than 20 extra signers.
    #[must_use]
    pub fn build(self) -> SignedTestEnvelope {
        let source_key = public_key_for_seed(self.source_seed);
        let source_strkey = account_id_for_seed(self.source_seed);

        let body = match (self.invocation, self.claim_balance_id) {
            (Some(invocation), _) => OperationBody::InvokeHostFunction(invocation),
            (None, Some(balance_id)) => {
                OperationBody::ClaimClaimableBalance(ClaimClaimableBalanceOp {
                    balance_id: ClaimableBalanceId::ClaimableBalanceIdTypeV0(Hash(balance_id)),
                })
            }
            (None, None) => OperationBody::Payment(PaymentOp {
                destination: match self.muxed_destination_id {
                    Some(id) => MuxedAccount::MuxedEd25519(stellar_xdr::MuxedAccountMed25519 {
                        id,
                        ed25519: Uint256(self.destination),
                    }),
                    None => MuxedAccount::Ed25519(Uint256(self.destination)),
                },
                asset: Asset::Native,
                amount: self.amount_stroops,
            }),
        };
        let operation = Operation {
            source_account: self
                .operation_source
                .map(|seed| MuxedAccount::Ed25519(Uint256(public_key_for_seed(seed)))),
            body,
        };

        let tx = Transaction {
            source_account: match self.muxed_source_id {
                Some(id) => MuxedAccount::MuxedEd25519(stellar_xdr::MuxedAccountMed25519 {
                    id,
                    ed25519: Uint256(source_key),
                }),
                None => MuxedAccount::Ed25519(Uint256(source_key)),
            },
            fee: 100,
            seq_num: SequenceNumber(self.sequence),
            cond: self
                .time_bounds
                .map_or(Preconditions::None, |(min_time, max_time)| {
                    Preconditions::Time(stellar_xdr::TimeBounds {
                        min_time: stellar_xdr::TimePoint(min_time),
                        max_time: stellar_xdr::TimePoint(max_time),
                    })
                }),
            memo: Memo::None,
            operations: vec![operation]
                .try_into()
                .unwrap_or_else(|_err| panic!("one operation must fit the operation list")),
            ext: TransactionExt::V0,
        };

        let inner_specs = self.inner_signatures.unwrap_or_else(|| {
            vec![SignatureSpec {
                seed: self.source_seed,
                passphrase: self.network_passphrase.clone(),
                hint_override: None,
            }]
        });

        let inner_tagged = TransactionSignaturePayloadTaggedTransaction::Tx(tx.clone());
        let inner_signatures: Vec<DecoratedSignature> = inner_specs
            .iter()
            .map(|spec| decorated_signature(spec, &inner_tagged))
            .collect();

        let inner_envelope = TransactionV1Envelope {
            tx,
            signatures: inner_signatures
                .try_into()
                .unwrap_or_else(|_err| panic!("signature list must fit the 20-signature bound")),
        };

        let mut account_ids: Vec<String> = vec![source_strkey.clone()];
        if let Some(seed) = self.operation_source {
            let strkey = account_id_for_seed(seed);
            if !account_ids.contains(&strkey) {
                account_ids.push(strkey);
            }
        }

        let (envelope, hash_tagged) = match self.fee_bump_source {
            None => {
                let tagged =
                    TransactionSignaturePayloadTaggedTransaction::Tx(inner_envelope.tx.clone());
                (TransactionEnvelope::Tx(inner_envelope), tagged)
            }
            Some(fee_seed) => {
                let fee_key = public_key_for_seed(fee_seed);
                let fee_strkey = account_id_for_seed(fee_seed);
                if !account_ids.contains(&fee_strkey) {
                    account_ids.push(fee_strkey);
                }

                let fee_bump_tx = FeeBumpTransaction {
                    fee_source: MuxedAccount::Ed25519(Uint256(fee_key)),
                    fee: 400,
                    inner_tx: FeeBumpTransactionInnerTx::Tx(inner_envelope),
                    ext: FeeBumpTransactionExt::V0,
                };

                let outer_specs = self.outer_signatures.unwrap_or_else(|| {
                    vec![SignatureSpec {
                        seed: fee_seed,
                        passphrase: self.network_passphrase.clone(),
                        hint_override: None,
                    }]
                });

                let tagged =
                    TransactionSignaturePayloadTaggedTransaction::TxFeeBump(fee_bump_tx.clone());
                let outer_signatures: Vec<DecoratedSignature> = outer_specs
                    .iter()
                    .map(|spec| decorated_signature(spec, &tagged))
                    .collect();

                let envelope = TransactionEnvelope::TxFeeBump(FeeBumpTransactionEnvelope {
                    tx: fee_bump_tx,
                    signatures: outer_signatures.try_into().unwrap_or_else(|_err| {
                        panic!("signature list must fit the 20-signature bound")
                    }),
                });
                (envelope, tagged)
            }
        };

        let envelope_xdr = envelope
            .to_xdr_base64(Limits::none())
            .unwrap_or_else(|err| panic!("TransactionEnvelope XDR encoding failed: {err}"));
        let tx_hash_hex = hex(&payload_hash(&self.network_passphrase, &hash_tagged));

        let mut ledger_accounts: Vec<LedgerAccount> = account_ids
            .iter()
            .map(|strkey| LedgerAccount::new(strkey_bytes(strkey)))
            .collect();
        for (account_id, change) in &self.ledger_overrides {
            let target = strkey_bytes(account_id);
            let Some(entry) = ledger_accounts.iter_mut().find(|a| a.key == target) else {
                panic!("ledger override names {account_id}, which is not a source account");
            };
            match change {
                LedgerAccountOverride::AddSigner(signer) => {
                    entry.extra_signers.push(signer.clone());
                }
                LedgerAccountOverride::Absent => entry.present = false,
            }
        }

        SignedTestEnvelope {
            source: source_strkey,
            source_seed: self.source_seed,
            sequence: self.sequence,
            destination: match self.muxed_destination_id {
                Some(id) => format!(
                    "{}",
                    stellar_strkey::ed25519::MuxedAccount {
                        ed25519: self.destination,
                        id,
                    }
                ),
                None => format!("{}", stellar_strkey::ed25519::PublicKey(self.destination)),
            },
            envelope_xdr,
            tx_hash_hex,
            ledger_entries_result: ledger_entries_result(&ledger_accounts),
            account_ids,
        }
    }
}

fn ledger_entries_result(accounts: &[LedgerAccount]) -> Value {
    let entries: Vec<Value> = accounts
        .iter()
        .filter(|a| a.present)
        .map(|a| {
            json!({
                "key": account_ledger_key(a.key),
                "xdr": account_entry(a),
                "lastModifiedLedgerSeq": FIXTURE_LEDGER_SEQ
            })
        })
        .collect();

    json!({
        "entries": entries,
        "latestLedger": FIXTURE_LEDGER_SEQ
    })
}

fn account_ledger_key(key: [u8; 32]) -> String {
    LedgerKey::Account(LedgerKeyAccount {
        account_id: AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(key))),
    })
    .to_xdr_base64(Limits::none())
    .unwrap_or_else(|err| panic!("LedgerKey XDR encoding failed: {err}"))
}

fn account_entry(account: &LedgerAccount) -> String {
    let entry = AccountEntry {
        account_id: AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(account.key))),
        balance: DEFAULT_BALANCE_STROOPS,
        seq_num: SequenceNumber(1),
        num_sub_entries: 0,
        inflation_dest: None,
        flags: 0,
        home_domain: String32::default(),
        thresholds: Thresholds([1, 0, 0, 0]),
        signers: account
            .extra_signers
            .clone()
            .try_into()
            .unwrap_or_else(|_err| panic!("signer list must fit the 20-signer bound")),
        ext: AccountEntryExt::V0,
    };
    LedgerEntryData::Account(entry)
        .to_xdr_base64(Limits::none())
        .unwrap_or_else(|err| panic!("AccountEntry XDR encoding failed: {err}"))
}

fn decorated_signature(
    spec: &SignatureSpec,
    tagged: &TransactionSignaturePayloadTaggedTransaction,
) -> DecoratedSignature {
    let signing_key = SigningKey::from_bytes(&spec.seed);
    let hash = payload_hash(&spec.passphrase, tagged);
    let signature = signing_key.sign(&hash);

    let public_key = signing_key.verifying_key().to_bytes();
    let hint = spec.hint_override.unwrap_or_else(|| {
        let mut derived = [0u8; 4];
        derived.copy_from_slice(&public_key[28..32]);
        derived
    });

    DecoratedSignature {
        hint: SignatureHint(hint),
        signature: Signature(
            signature
                .to_bytes()
                .to_vec()
                .try_into()
                .unwrap_or_else(|_err| panic!("an ed25519 signature is 64 bytes")),
        ),
    }
}

/// Returns the hash that a transaction signature covers.
fn payload_hash(
    passphrase: &str,
    tagged: &TransactionSignaturePayloadTaggedTransaction,
) -> [u8; 32] {
    let payload = TransactionSignaturePayload {
        network_id: Hash(Sha256::digest(passphrase.as_bytes()).into()),
        tagged_transaction: tagged.clone(),
    };
    let bytes = payload
        .to_xdr(Limits::none())
        .unwrap_or_else(|err| panic!("TransactionSignaturePayload XDR encoding failed: {err}"));
    Sha256::digest(&bytes).into()
}

/// The lifetime of an MPP challenge in the tests, in seconds.
///
/// It is below the six minutes that the wallet accepts.
pub const MPP_CHALLENGE_LIFETIME_SECS: u64 = 300;

/// The seed of the MPP server that settles a payment.
pub const MPP_SERVER_SEED: [u8; 32] = [3; 32];

/// The transaction hash of a settlement. Its first and last eight characters
/// differ, so a redaction that swaps them is noticed.
pub const MPP_TX_HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

/// [`MPP_TX_HASH`] as the wallet shortens it.
pub const MPP_TX_HASH_REDACTED: &str = "01234567...89abcdef";

/// A receipt that names [`MPP_TX_HASH`], as canonical JSON. Its digest is
/// [`sha256_hex`] of these bytes.
pub const MPP_RECEIPT: &str = r#"{"method":"stellar","reference":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","status":"success","timestamp":"2026-07-16T12:00:00Z"}"#;

/// Returns the envelope that an MPP server makes from a `Payment` credential, as
/// base64 XDR.
///
/// The account of [`MPP_SERVER_SEED`] becomes the source, with sequence number 2.
/// The signatures of the credential's envelope stay and no longer fit, so pass a
/// credential without any and sign the result.
///
/// # Panics
///
/// Panics if `authorization` is not a `Payment` credential with a v1 envelope.
#[must_use]
pub fn mpp_server_envelope(authorization: &str) -> String {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use stellar_xdr::ReadXdr as _;

    let token = authorization
        .strip_prefix("Payment ")
        .unwrap_or_else(|| panic!("an HTTP credential has the Payment scheme"));
    let bytes = URL_SAFE_NO_PAD
        .decode(token)
        .unwrap_or_else(|err| panic!("credential base64url decode failed: {err}"));
    let credential: Value = serde_json::from_slice(&bytes)
        .unwrap_or_else(|err| panic!("credential JSON decode failed: {err}"));
    let transaction = credential["payload"]["transaction"]
        .as_str()
        .unwrap_or_else(|| panic!("the credential carries a transaction"));
    let Ok(TransactionEnvelope::Tx(mut envelope)) =
        TransactionEnvelope::from_xdr_base64(transaction, Limits::none())
    else {
        panic!("the credential carries a v1 transaction envelope")
    };
    envelope.tx.source_account =
        MuxedAccount::Ed25519(Uint256(public_key_for_seed(MPP_SERVER_SEED)));
    envelope.tx.seq_num = SequenceNumber(2);
    TransactionEnvelope::Tx(envelope)
        .to_xdr_base64(Limits::none())
        .unwrap_or_else(|err| panic!("TransactionEnvelope XDR encoding failed: {err}"))
}

/// Makes `server` report a testnet settlement in ledger 1234 and returns its
/// transaction hash.
///
/// `signed_xdr` is the signed form of [`mpp_server_envelope`]. The caller signs,
/// because this crate cannot depend on the wallet's signing code. The mock has
/// priority 1 and answers each `getTransaction` request, whatever its hash.
///
/// # Panics
///
/// Panics if `signed_xdr` is not a v1 or a fee-bump envelope.
pub async fn serve_mpp_settlement(server: &wiremock::MockServer, signed_xdr: &str) -> String {
    let hash = transaction_hash_hex(signed_xdr, TESTNET_PASSPHRASE);
    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .and(wiremock::matchers::body_partial_json(
            json!({"method": "getTransaction"}),
        ))
        .respond_with(crate::EchoIdResponder::new(json!({
            "status": "SUCCESS",
            "txHash": hash,
            "ledger": 1_234,
            "envelopeXdr": signed_xdr,
        })))
        .with_priority(1)
        .mount(server)
        .await;
    hash
}

/// Returns the hash that an endpoint of the network `passphrase` reports for an
/// envelope, in lowercase hex.
///
/// # Panics
///
/// Panics if `envelope_xdr` is not a v1 or a fee-bump envelope.
#[must_use]
pub fn transaction_hash_hex(envelope_xdr: &str, passphrase: &str) -> String {
    use stellar_xdr::{FeeBumpTransactionInnerTx, ReadXdr as _};

    let envelope = TransactionEnvelope::from_xdr_base64(envelope_xdr, Limits::none())
        .unwrap_or_else(|err| panic!("TransactionEnvelope decode failed: {err}"));
    let tagged = match &envelope {
        TransactionEnvelope::Tx(v1) => {
            TransactionSignaturePayloadTaggedTransaction::Tx(v1.tx.clone())
        }
        TransactionEnvelope::TxFeeBump(fb) => {
            let FeeBumpTransactionInnerTx::Tx(_) = &fb.tx.inner_tx;
            TransactionSignaturePayloadTaggedTransaction::TxFeeBump(fb.tx.clone())
        }
        TransactionEnvelope::TxV0(_) => {
            panic!("a legacy TxV0 envelope has no tagged-transaction form")
        }
    };
    hex(&payload_hash(passphrase, &tagged))
}

/// Returns the hash that names an envelope in receipts and audit rows.
///
/// It is the SHA-256 digest of the base64 text, not the transaction hash.
#[must_use]
pub fn envelope_hash(envelope_xdr: &str) -> String {
    hex(&Sha256::digest(envelope_xdr.as_bytes()))
}

/// Checks both identifiers of a failed transaction against the signed bytes.
///
/// # Panics
///
/// Panics for an invalid envelope or a missing or incorrect identifier.
pub fn assert_failed_transaction_hashes(details: &Value, envelope_xdr: &str, passphrase: &str) {
    assert_eq!(
        details["tx_hash"],
        transaction_hash_hex(envelope_xdr, passphrase)
    );
    assert_eq!(details["envelope_hash"], envelope_hash(envelope_xdr));
}

/// Returns [`transaction_hash_hex`] of the envelope in a `sendTransaction`
/// request, for a mock that answers with the hash of what it received.
///
/// # Panics
///
/// Panics if the request has no valid envelope.
#[must_use]
pub fn send_transaction_hash_hex(request_body: &Value, passphrase: &str) -> String {
    let envelope_xdr = request_body
        .get("params")
        .and_then(|p| p.get("transaction"))
        .and_then(Value::as_str)
        .unwrap_or_else(|| {
            panic!("sendTransaction request carries no `params.transaction` string")
        });
    transaction_hash_hex(envelope_xdr, passphrase)
}

fn strkey_bytes(strkey: &str) -> [u8; 32] {
    match stellar_strkey::ed25519::PublicKey::from_string(strkey) {
        Ok(pk) => pk.0,
        Err(err) => panic!("invalid G-strkey {strkey}: {err}"),
    }
}

/// Returns the SHA-256 digest of `bytes` in lowercase hex.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut out, b| {
            use std::fmt::Write as _;
            let _ = write!(out, "{b:02x}");
            out
        })
}
