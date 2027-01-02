//! Test fixtures: classic pending approvals whose stored summary agrees with
//! their envelope.
//!
//! Compiled only under `#[cfg(test)]` or the `test-helpers` feature. Every
//! approval surface decodes a classic entry from its envelope and refuses an
//! entry whose stored digest is not the digest of that envelope, so a test
//! that attests or renders such an entry needs a real envelope. These
//! builders encode one: a single-operation `TransactionV1Envelope` whose
//! values are the arguments, and the matching pending entry.

#![allow(
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_arguments,
    reason = "test fixtures: a malformed argument is a bug in the calling test"
)]

use stellar_xdr::{
    AccountId, AlphaNum4, AlphaNum12, Asset, AssetCode4, AssetCode12, ChangeTrustAsset,
    ChangeTrustOp, ClaimClaimableBalanceOp, ClaimableBalanceId, Hash, Limits, Memo, MuxedAccount,
    Operation, OperationBody, PaymentOp, Preconditions, PublicKey, SequenceNumber, Transaction,
    TransactionEnvelope, TransactionExt, TransactionV1Envelope, Uint256, VecM, WriteXdr,
};

use super::store::PendingApproval;

/// Checks both representations of a preparation or opt-in deadline.
///
/// # Panics
///
/// Panics if either field is absent or disagrees with the expected deadline.
#[track_caller]
pub fn assert_approval_expiry(approval: &serde_json::Value, expected_ms: u64) {
    assert_eq!(approval["expires_at_unix_ms"], expected_ms);
    assert_eq!(
        approval["expires_at_utc"],
        crate::timefmt::unix_ms_to_rfc3339(expected_ms)
    );
}

/// A fresh approval nonce, which a toolset grant of a test takes as its ID.
#[must_use]
pub fn approval_nonce() -> String {
    super::store::generate_approval_nonce()
}

/// The binding of `profile_name` on testnet with standard protections, which
/// admits standard consent.
#[must_use]
pub fn standard_binding(profile_name: &str) -> super::AttestationBinding<'_> {
    super::AttestationBinding::for_requirements(
        profile_name,
        crate::profile::ProtectionRequirements::effective(
            crate::profile::caip2::Caip2::Testnet,
            None,
        ),
    )
}

/// Rewrites the inbox row of `nonce` in the approval store at `path`.
///
/// # Panics
/// Panics if the store cannot be read or written, or holds no such row.
pub fn edit_inbox_row(
    path: &std::path::Path,
    nonce: &str,
    edit: impl FnOnce(&mut toml_edit::Table),
) {
    let mut document = std::fs::read_to_string(path)
        .expect("the inbox row")
        .parse::<toml_edit::DocumentMut>()
        .expect("the inbox row");
    let entry = document["pending"]
        .as_array_of_tables_mut()
        .expect("the inbox row")
        .iter_mut()
        .find(|entry| {
            entry
                .get("approval_nonce")
                .and_then(toml_edit::Item::as_str)
                == Some(nonce)
        })
        .expect("the inbox row");
    edit(entry);
    std::fs::write(path, document.to_string()).expect("the inbox row");
}

/// Replaces the recorded attestation of `nonce` with `attestation`. Without
/// one it removes the attestation and its approver, so the entry reads as
/// undecided.
///
/// # Panics
///
/// Panics as [`edit_inbox_row`] does.
pub fn replace_recorded_attestation(
    path: &std::path::Path,
    nonce: &str,
    attestation: Option<&str>,
) {
    edit_inbox_row(path, nonce, |row| match attestation {
        Some(attestation) => row["attestation_blob_b64"] = toml_edit::value(attestation),
        None => {
            row.remove("attestation_blob_b64");
            row.remove("attested_approver");
        }
    });
}

/// An edit of one inbox row, as [`edit_inbox_row`] takes it.
pub type InboxRowEdit = fn(&mut toml_edit::Table);

/// Ends the waiting time of a row at the moment it was created.
pub const EXPIRE_ROW: InboxRowEdit = |row| {
    row["expires_at_unix_ms"] = row["created_at_unix_ms"].clone();
};

/// Makes the stored terms of a classic row contradict each other: its digest is
/// no longer that of its envelope.
pub const CONTRADICT_ROW: InboxRowEdit = |row| {
    row["envelope_sha256_hex"] = toml_edit::value("ab".repeat(32));
};

/// Edits after which an approved row releases nothing: its waiting time is over,
/// its attestation does not decode, or its stored terms contradict each other.
/// The last one needs a classic entry.
pub const UNUSABLE_APPROVAL_EDITS: [(&str, InboxRowEdit); 3] = [
    ("expired", EXPIRE_ROW),
    ("undecodable", |row| {
        row["attestation_blob_b64"] = toml_edit::value("not an attestation");
    }),
    ("inconsistent", CONTRADICT_ROW),
];

/// Each stored kind name that
/// [`ApprovalKind::shown_name`](super::store::ApprovalKind::shown_name)
/// translates, with its words, then an unknown and a hostile name, which it
/// returns unchanged.
pub const SHOWN_KIND_NAMES: [(&str, &str); 12] = [
    ("PaymentSimulated", "payment"),
    ("X402Payment", "x402 payment"),
    ("TrustlineSimulated", "trustline"),
    ("ClaimSimulated", "claim"),
    ("MppChargeSimulated", "charge"),
    ("ToolsetFirstInvokeGate", "toolset access"),
    ("TrustlineClawbackOptIn", "clawback opt-in"),
    ("RuleProposalSimulated", "rule proposal"),
    ("SignWithPasskey", "passkey signature"),
    ("RegisterPasskey", "passkey registration"),
    ("LaterKind", "LaterKind"),
    ("<b>\u{202e}\u{1b}[2K", "<b>\u{202e}\u{1b}[2K"),
];

/// A valid business ID that would close an unescaped JSON data island.
pub const INBOX_REFERENCE: &str = "</script><b>approved</b>&";

/// Marks revocations and agent references after the server releases the inbox lock.
///
/// # Errors
/// Returns the unavailable-policy error when the fixture has no revocation data.
///
/// # Panics
/// Panics if the supplied inbox is still locked or cannot be opened.
pub fn mark_inbox_views(
    views: &mut [super::PendingApprovalView],
    inbox: Option<&std::path::Path>,
    revoked: Option<&std::collections::BTreeSet<String>>,
) -> Result<(), crate::WalletError> {
    if let Some(path) = inbox {
        super::PendingApprovalStore::open(path.to_path_buf())
            .expect("release the inbox before reading revocations");
    }
    let revoked = revoked.ok_or(crate::ApprovalFailure::PresencePolicyUnavailable)?;
    for view in views {
        if !view.is_tombstone() {
            view.revoked = revoked.contains(&view.approval_nonce);
            view.agent_reference = Some(INBOX_REFERENCE.to_owned());
        }
    }
    Ok(())
}

/// Inserts one payment per state into the approval store at `path`: undecided,
/// approved, rejected and spent. Returns the nonces in that order. Each payment
/// carries `memo`, which a rejected or spent entry no longer shows.
///
/// # Panics
/// Panics if the store or the clock cannot be read, or the memo exceeds 28
/// bytes.
pub fn insert_payment_per_state(path: &std::path::Path, memo: Option<&str>) -> [String; 4] {
    let mut store = super::PendingApprovalStore::open(path.to_path_buf()).expect("fixture store");
    let now = crate::timefmt::now_unix_ms().expect("clock");
    let nonces = [1, 2, 3, 4].map(|seq_num| {
        let envelope = payment_envelope(
            "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY",
            "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL",
            "XLM",
            1_000,
            memo,
            100,
            seq_num,
        );
        let entry = PendingApproval::new_payment_pending_until(
            envelope,
            super::process_uid_for_attestation().expect("process uid"),
            now,
            now + super::store::DEFAULT_TTL_MS,
            now,
            None,
        )
        .expect("fixture payment entry");
        let nonce = entry.approval_nonce.clone();
        store.insert(entry, now).expect("fixture entry");
        nonce
    });
    store
        .record_attestation(&nonces[1], [0x11; 32], super::AttestedApprover::Local)
        .expect("fixture approval");
    assert!(
        store
            .reject(&nonces[2], now, super::store::DEFAULT_TTL_MS)
            .expect("fixture rejection")
    );
    assert!(
        store
            .consume(
                &nonces[3],
                &"ab".repeat(32),
                super::ConsumedOutcome::Confirmed
            )
            .expect("fixture submission")
    );
    nonces
}

/// Inserts two undecided entries that no approval page can approve into the
/// approval store at `path`: a payment whose terms contradict each other, and a
/// passkey signature. Returns the nonces in that order.
///
/// # Panics
/// Panics if the store or the clock cannot be read.
pub fn insert_unapprovable(path: &std::path::Path) -> [String; 2] {
    let uid = super::process_uid_for_attestation().expect("process uid");
    let account = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";
    let ttl = super::store::DEFAULT_TTL_MS;
    let entries = [
        payment_pending(
            account,
            account,
            "XLM",
            1_000,
            None,
            100,
            1,
            uid.clone(),
            ttl,
        ),
        PendingApproval::new_passkey_pending(
            [0x01; 32],
            vec![0; 32],
            "CAAAA...BBBBB".to_owned(),
            vec![0],
            [0x02; 32],
            "localhost".to_owned(),
            uid,
            ttl,
        )
        .expect("fixture passkey entry"),
    ];
    let nonces = entries.each_ref().map(|entry| entry.approval_nonce.clone());
    let mut store = super::PendingApprovalStore::open(path.to_path_buf()).expect("fixture store");
    for entry in entries {
        store
            .insert(entry, crate::timefmt::now_unix_ms().expect("clock"))
            .expect("fixture entry");
    }
    drop(store);
    edit_inbox_row(path, &nonces[0], CONTRADICT_ROW);
    nonces
}

/// Saves fixture credentials touched since `mutations` began, retaining earlier snapshot entries.
///
/// # Panics
/// Panics if fixture credentials or the snapshot cannot be read or written.
pub fn save_process_keyring(
    path: &std::path::Path,
    mutations: &stellar_agent_test_support::keyring_mock::MutationLog,
) {
    use std::collections::BTreeSet;
    type Entry = (String, String, Vec<u8>);
    let old: Vec<Entry> = if path.exists() {
        serde_json::from_slice(&std::fs::read(path).expect("read fixture keys"))
            .expect("fixture keys")
    } else {
        Vec::new()
    };
    let coordinates: BTreeSet<(String, String)> = old
        .into_iter()
        .map(|(service, account, _)| (service, account))
        .chain(
            mutations
                .mutations()
                .into_iter()
                .map(|m| (m.service, m.account)),
        )
        .collect();
    let mut entries = Vec::new();
    for (service, account) in coordinates {
        match keyring_core::Entry::new(&service, &account)
            .expect("fixture coordinate")
            .get_secret()
        {
            Ok(secret) => entries.push((service, account, secret)),
            Err(keyring_core::Error::NoEntry) => {}
            Err(error) => panic!("fixture key read failed: {error}"),
        }
    }
    std::fs::write(
        path,
        serde_json::to_vec(&entries).expect("fixture keys serialize"),
    )
    .expect("write fixture keys");
}

/// Restores an isolated process's fixture keyring and starts recording its changes.
///
/// # Panics
/// Panics if a fixture snapshot cannot be read or installed.
pub fn restore_process_keyring(
    path: &std::path::Path,
) -> stellar_agent_test_support::keyring_mock::MutationLog {
    let entries: Vec<(String, String, Vec<u8>)> =
        serde_json::from_slice(&std::fs::read(path).expect("read fixture keys"))
            .expect("fixture keys");
    stellar_agent_test_support::keyring_mock::install().expect("fixture keyring");
    for (service, account, secret) in entries {
        keyring_core::Entry::new(&service, &account)
            .expect("fixture coordinate")
            .set_secret(&secret)
            .expect("restore fixture key");
    }
    stellar_agent_test_support::keyring_mock::record_mutations().expect("fixture key changes")
}

fn account_bytes(g_strkey: &str) -> [u8; 32] {
    stellar_strkey::ed25519::PublicKey::from_string(g_strkey)
        .expect("fixture account is a G-strkey")
        .0
}

fn account_id(g_strkey: &str) -> AccountId {
    AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(account_bytes(
        g_strkey,
    ))))
}

/// `"XLM"` or `"CODE:Gissuer"` as an XDR asset.
fn asset(asset: &str) -> Asset {
    if asset == "XLM" {
        return Asset::Native;
    }
    let (code, issuer) = asset.split_once(':').expect("asset is CODE:ISSUER");
    let issuer = account_id(issuer);
    if code.len() <= 4 {
        let mut bytes = [0u8; 4];
        bytes[..code.len()].copy_from_slice(code.as_bytes());
        Asset::CreditAlphanum4(AlphaNum4 {
            asset_code: AssetCode4(bytes),
            issuer,
        })
    } else {
        let mut bytes = [0u8; 12];
        bytes[..code.len()].copy_from_slice(code.as_bytes());
        Asset::CreditAlphanum12(AlphaNum12 {
            asset_code: AssetCode12(bytes),
            issuer,
        })
    }
}

fn memo(text: Option<&str>) -> Memo {
    text.map_or(Memo::None, |text| {
        Memo::Text(
            text.as_bytes()
                .to_vec()
                .try_into()
                .expect("memo text within 28 bytes"),
        )
    })
}

/// Encodes a single-operation v1 envelope with `source` as the transaction
/// source and no operation source.
///
/// # Panics
///
/// Panics when `source` is not a G-strkey or the XDR envelope fails to encode.
#[must_use]
pub fn envelope(source: &str, body: OperationBody, memo: Memo, fee: u32, seq_num: i64) -> String {
    TransactionEnvelope::Tx(TransactionV1Envelope {
        tx: Transaction {
            source_account: MuxedAccount::Ed25519(Uint256(account_bytes(source))),
            fee,
            seq_num: SequenceNumber(seq_num),
            cond: Preconditions::None,
            memo,
            operations: vec![Operation {
                source_account: None,
                body,
            }]
            .try_into()
            .expect("one operation"),
            ext: TransactionExt::V0,
        },
        signatures: VecM::default(),
    })
    .to_xdr_base64(Limits::none())
    .expect("fixture envelope encodes")
}

/// A `Payment` envelope to a G account or an M address.
///
/// # Panics
///
/// Panics when the source or an issuer is not a G-strkey, the destination is
/// not a canonical G or M address, an asset is not `"XLM"` or
/// `"CODE:Gissuer"`, or a memo exceeds 28 bytes.
#[must_use]
pub fn payment_envelope(
    source: &str,
    destination: &str,
    asset_id: &str,
    amount_stroops: i64,
    memo_text: Option<&str>,
    fee: u32,
    seq_num: i64,
) -> String {
    envelope(
        source,
        OperationBody::Payment(PaymentOp {
            destination: crate::payment_accounts::PaymentAccount::parse(destination)
                .expect("fixture destination is a G or M address")
                .to_muxed_account(),
            asset: asset(asset_id),
            amount: amount_stroops,
        }),
        memo(memo_text),
        fee,
        seq_num,
    )
}

/// A `ChangeTrust` envelope; `limit_stroops` `None` is the unlimited limit.
///
/// # Panics
///
/// Panics when `holder` or `asset_issuer` is not a G-strkey, `asset_code` is
/// longer than 12 bytes, or the XDR envelope fails to encode.
#[must_use]
pub fn change_trust_envelope(
    holder: &str,
    asset_code: &str,
    asset_issuer: &str,
    limit_stroops: Option<i64>,
    fee: u32,
    seq_num: i64,
) -> String {
    let line = match asset(&format!("{asset_code}:{asset_issuer}")) {
        Asset::CreditAlphanum4(a) => ChangeTrustAsset::CreditAlphanum4(a),
        Asset::CreditAlphanum12(a) => ChangeTrustAsset::CreditAlphanum12(a),
        Asset::Native => unreachable!("a credit asset"),
    };
    envelope(
        holder,
        OperationBody::ChangeTrust(ChangeTrustOp {
            line,
            limit: limit_stroops.unwrap_or(i64::MAX),
        }),
        Memo::None,
        fee,
        seq_num,
    )
}

/// A `ClaimClaimableBalance` envelope for the balance whose 32-byte hash is
/// `balance_hash`.
///
/// # Panics
///
/// Panics when the source is not a G-strkey.
#[must_use]
pub fn claim_envelope(source: &str, balance_hash: [u8; 32], fee: u32, seq_num: i64) -> String {
    envelope(
        source,
        OperationBody::ClaimClaimableBalance(ClaimClaimableBalanceOp {
            balance_id: ClaimableBalanceId::ClaimableBalanceIdTypeV0(Hash(balance_hash)),
        }),
        Memo::None,
        fee,
        seq_num,
    )
}

/// A transfer of one stroop of `context`'s asset through its asset contract,
/// from the G account of key `[1; 32]` to the C contract of key `[2; 32]`.
///
/// The transfer has one SourceAccount authorization, sequence 77, and a
/// 500,100 stroop fee of which 500,000 is the resource fee.
///
/// # Panics
///
/// Panics when the context's asset has no contract identifier.
#[must_use]
pub fn sac_transfer(context: &crate::sac_payment::SacPaymentContext) -> TransactionV1Envelope {
    use stellar_xdr::{
        ContractId, HostFunction, InvokeContractArgs, InvokeHostFunctionOp, ScAddress, ScSymbol,
        ScVal, SorobanAuthorizationEntry, SorobanAuthorizedFunction, SorobanAuthorizedInvocation,
        SorobanCredentials, SorobanTransactionData,
    };
    let asset = match context.asset() {
        super::IntentAsset::Native => crate::asset_id::CanonicalAsset::Native,
        super::IntentAsset::Issued { code, issuer } => {
            crate::asset_id::CanonicalAsset::classic(code, issuer).expect("validated asset")
        }
    };
    let contract = stellar_strkey::Contract::from_string(
        &asset
            .sac_contract_id(context.chain().network_passphrase())
            .expect("asset contract identifier"),
    )
    .expect("C strkey");
    let invoke = InvokeContractArgs {
        contract_address: ScAddress::Contract(ContractId(Hash(contract.0))),
        function_name: ScSymbol("transfer".try_into().expect("symbol")),
        args: vec![
            ScVal::Address(ScAddress::Account(AccountId(
                PublicKey::PublicKeyTypeEd25519(Uint256([1; 32])),
            ))),
            ScVal::Address(ScAddress::Contract(ContractId(Hash([2; 32])))),
            ScVal::from(1_i128),
        ]
        .try_into()
        .expect("three arguments"),
    };
    let auth = SorobanAuthorizationEntry {
        credentials: SorobanCredentials::SourceAccount,
        root_invocation: SorobanAuthorizedInvocation {
            function: SorobanAuthorizedFunction::ContractFn(invoke.clone()),
            sub_invocations: VecM::default(),
        },
    };
    TransactionV1Envelope {
        tx: Transaction {
            source_account: MuxedAccount::Ed25519(Uint256([1; 32])),
            fee: 500_100,
            seq_num: SequenceNumber(77),
            cond: Preconditions::None,
            memo: Memo::None,
            operations: vec![Operation {
                source_account: None,
                body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
                    host_function: HostFunction::InvokeContract(invoke),
                    auth: vec![auth].try_into().expect("one authorization"),
                }),
            }]
            .try_into()
            .expect("one operation"),
            ext: TransactionExt::V1(SorobanTransactionData {
                resource_fee: 500_000,
                ..Default::default()
            }),
        },
        signatures: VecM::default(),
    }
}

/// A contract payment entry over [`sac_transfer`] for `asset` on `chain`,
/// created now with a one hour lifetime.
///
/// # Panics
///
/// Panics when the asset is not a valid classic asset.
#[must_use]
pub fn sac_payment_pending(
    chain: crate::profile::caip2::Caip2,
    asset: super::IntentAsset,
) -> PendingApproval {
    let context =
        crate::sac_payment::SacPaymentContext::new(chain, asset).expect("valid fixture context");
    let envelope = TransactionEnvelope::Tx(sac_transfer(&context))
        .to_xdr_base64(Limits::none())
        .expect("fixture envelope encodes");
    PendingApproval::new_sac_payment_pending(envelope, context, "1000".to_owned(), 3_600_000)
        .expect("fixture contract payment")
}

/// Canonical intent matching the SAC fixture with the supplied policy binding.
///
/// # Panics
/// Panics when `entry` is not a valid contextual contract payment.
#[must_use]
pub fn sac_payment_intent(
    entry: &PendingApproval,
    policy_digest: [u8; 32],
    cap: u32,
) -> super::ClassicIntent {
    let super::ApprovalKind::PaymentSimulated {
        envelope_xdr_b64,
        sac_payment_context: Some(context),
        ..
    } = &entry.kind
    else {
        panic!("contract fixture required");
    };
    let payment =
        crate::sac_payment::verify_sac_payment(envelope_xdr_b64, context).expect("fixture payment");
    super::ClassicIntent::new(
        super::IntentBase::new(
            context.chain().to_string(),
            payment.summary().source,
            policy_digest,
            cap,
            super::MemoFact::None,
        )
        .expect("fixture base"),
        payment.intent_payload(Some(100)),
    )
    .expect("fixture intent")
}

/// The canonical 72-hex id and the `B...` strkey of the balance whose hash is
/// `balance_hash`.
#[must_use]
pub fn balance_ids(balance_hash: [u8; 32]) -> (String, String) {
    (
        format!("00000000{}", crate::hex::encode(&balance_hash)),
        format!("{}", stellar_strkey::ClaimableBalance::V0(balance_hash)),
    )
}

#[cfg(test)]
pub(super) fn sc_account(byte: u8) -> stellar_xdr::ScAddress {
    stellar_xdr::ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(
        [byte; 32],
    ))))
}

/// The address of the contract `[byte; 32]`.
#[must_use]
pub fn sc_contract(byte: u8) -> stellar_xdr::ScAddress {
    stellar_xdr::ScAddress::Contract(stellar_xdr::ContractId(Hash([byte; 32])))
}

/// An `X402Payment` entry on `chain`: a transfer of 10 units of the token
/// contract `[3; 32]` from `source` to `destination`.
///
/// # Panics
///
/// Panics when the process UID cannot be read.
#[must_use]
pub fn x402_pending_on_chain(
    chain: crate::profile::caip2::Caip2,
    source: stellar_xdr::ScAddress,
    destination: stellar_xdr::ScAddress,
    ttl_ms: u64,
) -> PendingApproval {
    use sha2::Digest as _;
    let root = stellar_agent_test_support::xdr_fixtures::token_invocation(
        [3; 32],
        "transfer",
        source,
        destination,
        10,
    );
    PendingApproval::new_x402_pending(
        &sha2::Sha256::digest(chain.network_passphrase().as_bytes()).into(),
        &root,
        None,
        super::process_uid_for_attestation().expect("process uid"),
        ttl_ms,
    )
    .expect("x402 entry")
}

/// An `X402Payment` entry on `chain` whose invocation is a token call other
/// than a transfer. Its intent digest matches that invocation, so only the
/// missing payment terms make it inconsistent.
///
/// # Panics
///
/// Panics when the process UID cannot be read.
#[must_use]
pub fn x402_without_terms(chain: crate::profile::caip2::Caip2, ttl_ms: u64) -> PendingApproval {
    use sha2::Digest as _;
    let (source, destination) = (sc_contract(4), sc_contract(5));
    let root = stellar_agent_test_support::xdr_fixtures::token_invocation(
        [3; 32],
        "approve",
        source.clone(),
        destination.clone(),
        10,
    );
    let mut entry = x402_pending_on_chain(chain, source, destination, ttl_ms);
    let super::store::ApprovalKind::X402Payment {
        intent_digest,
        root_invocation_xdr,
        ..
    } = &mut entry.kind
    else {
        panic!("x402 entry");
    };
    *intent_digest = super::subject::soroban_intent_digest(
        &sha2::Sha256::digest(chain.network_passphrase().as_bytes()).into(),
        &root,
    )
    .expect("intent digest");
    *root_invocation_xdr = root.to_xdr_base64(Limits::none()).expect("invocation");
    entry
}

/// An `X402Payment` entry on `chain` whose invocation does not decode. A store
/// file that holds it does not load.
///
/// # Panics
///
/// Panics when the process UID cannot be read.
#[must_use]
pub fn x402_undecodable(chain: crate::profile::caip2::Caip2, ttl_ms: u64) -> PendingApproval {
    /// Three bytes, one short of the first XDR field of an invocation.
    const TRUNCATED_INVOCATION_XDR: &str = "AAAA";
    let mut entry = x402_without_terms(chain, ttl_ms);
    let super::store::ApprovalKind::X402Payment {
        root_invocation_xdr,
        ..
    } = &mut entry.kind
    else {
        panic!("x402 entry");
    };
    TRUNCATED_INVOCATION_XDR.clone_into(root_invocation_xdr);
    entry
}

pub(super) fn classic_intent_no_memo(
    chain: crate::profile::caip2::Caip2,
    source: String,
    policy_digest: [u8; 32],
    payload: super::IntentPayload,
) -> super::ClassicIntent {
    super::ClassicIntent::new(
        super::IntentBase::new(
            chain.caip2_str().to_owned(),
            source,
            policy_digest,
            100,
            super::MemoFact::None,
        )
        .expect("intent base"),
        payload,
    )
    .expect("classic intent")
}

/// A `PaymentSimulated` entry over [`payment_envelope`], its summary fields
/// equal to the envelope's values.
///
/// # Panics
///
/// Panics when the source or an issuer is not a G-strkey, the destination is
/// not a canonical G or M address, an asset is not `"XLM"` or
/// `"CODE:Gissuer"`, or a memo exceeds 28 bytes.
#[must_use]
pub fn payment_pending(
    source: &str,
    destination: &str,
    asset_id: &str,
    amount_stroops: i64,
    memo_text: Option<&str>,
    fee: u32,
    seq_num: i64,
    process_uid: String,
    ttl_ms: u64,
) -> PendingApproval {
    let envelope = payment_envelope(
        source,
        destination,
        asset_id,
        amount_stroops,
        memo_text,
        fee,
        seq_num,
    );
    PendingApproval::new_payment_pending(
        envelope.clone(),
        envelope.as_bytes(),
        destination.to_owned(),
        amount_stroops,
        asset_id.to_owned(),
        memo_text.map(ToOwned::to_owned),
        fee,
        seq_num,
        process_uid,
        ttl_ms,
    )
    .expect("fixture payment entry")
}

/// An unattested `TrustlineClawbackOptIn` entry of this process for the `USDC`
/// of `issuer` on `network`, with the default lifetime.
///
/// # Panics
///
/// Panics when `network` or `issuer` is invalid, or the process UID or the
/// clock cannot be read.
#[must_use]
pub fn clawback_opt_in_pending(network: &str, issuer: &str) -> PendingApproval {
    PendingApproval::new_trustline_clawback_opt_in_pending(
        network.to_owned(),
        "USDC".to_owned(),
        issuer.to_owned(),
        super::process_uid_for_attestation().expect("process uid"),
        super::store::DEFAULT_TTL_MS,
    )
    .expect("fixture opt-in entry")
}

/// A `TrustlineSimulated` entry over [`change_trust_envelope`].
///
/// # Panics
///
/// Panics when `holder` or `asset_issuer` is not a G-strkey, `asset_code` is
/// not a valid 1-12 byte credit asset code, the XDR envelope fails to encode,
/// or `PendingApproval::new_trustline_pending` rejects the entry fields.
#[must_use]
pub fn trustline_pending(
    holder: &str,
    asset_code: &str,
    asset_issuer: &str,
    limit_stroops: Option<i64>,
    fee: u32,
    seq_num: i64,
    process_uid: String,
    ttl_ms: u64,
) -> PendingApproval {
    let envelope = change_trust_envelope(
        holder,
        asset_code,
        asset_issuer,
        limit_stroops,
        fee,
        seq_num,
    );
    PendingApproval::new_trustline_pending(
        envelope.clone(),
        envelope.as_bytes(),
        holder.to_owned(),
        asset_code.to_owned(),
        asset_issuer.to_owned(),
        limit_stroops,
        fee,
        seq_num,
        process_uid,
        ttl_ms,
    )
    .expect("fixture trustline entry")
}

/// A `ClaimSimulated` entry over [`claim_envelope`]; `value` is the stored
/// asset and amount, which the envelope does not carry.
///
/// # Panics
///
/// Panics when `source` is not a G-strkey, the XDR envelope fails to encode, or
/// `PendingApproval::new_claim_pending` / `new_claim_pending_unvalued` rejects
/// the entry fields.
#[must_use]
pub fn claim_pending(
    source: &str,
    balance_hash: [u8; 32],
    value: Option<(&str, i64)>,
    fee: u32,
    seq_num: i64,
    process_uid: String,
    ttl_ms: u64,
) -> PendingApproval {
    let envelope = claim_envelope(source, balance_hash, fee, seq_num);
    let (hex72, strkey) = balance_ids(balance_hash);
    match value {
        Some((asset_id, amount_stroops)) => PendingApproval::new_claim_pending(
            envelope.clone(),
            envelope.as_bytes(),
            hex72,
            strkey,
            asset_id.to_owned(),
            amount_stroops,
            source.to_owned(),
            fee,
            seq_num,
            process_uid,
            ttl_ms,
        ),
        None => PendingApproval::new_claim_pending_unvalued(
            envelope.clone(),
            envelope.as_bytes(),
            hex72,
            strkey,
            source.to_owned(),
            fee,
            seq_num,
            process_uid,
            ttl_ms,
        ),
    }
    .expect("fixture claim entry")
}

/// Binds the displayed terms of an MPP test entry to deterministic context
/// and challenge digests on testnet.
///
/// # Panics
///
/// Panics when the entry's challenge expiry exceeds `i64::MAX`.
#[must_use]
pub fn bind_mpp_entry(mut entry: PendingApproval) -> PendingApproval {
    use super::mpp::{MppAuthorizationContext, MppChargeTerms, authorization_fingerprint};
    use sha2::{Digest as _, Sha256};
    if let super::store::ApprovalKind::MppChargeSimulated {
        authorization_fingerprint: fingerprint,
        authorization_context,
        profile,
        payer,
        amount,
        currency,
        recipient,
        challenge_expires_at_unix,
        ..
    } = &mut entry.kind
    {
        let context = MppAuthorizationContext {
            context_digest: [0x31; 32],
            challenge_digest: [0x32; 32],
            network_passphrase_hash: Sha256::digest(
                crate::profile::caip2::TESTNET_PASSPHRASE.as_bytes(),
            )
            .into(),
        };
        *fingerprint = authorization_fingerprint(
            &MppChargeTerms {
                profile,
                payer,
                amount,
                currency,
                recipient,
                effective_expires_at_unix: i64::try_from(*challenge_expires_at_unix)
                    .expect("fixture expiry fits i64"),
            },
            &context,
        );
        *authorization_context = Some(context);
    }
    entry
}

/// An MPP entry whose displayed terms match its authorization fingerprint.
///
/// # Panics
///
/// Panics if the test clock or fixed terms are invalid.
#[must_use]
pub fn mpp_pending() -> PendingApproval {
    mpp_pending_for("a", "1000")
}

/// [`mpp_pending`] bound to `profile` and to the process of `process_uid`.
///
/// # Panics
///
/// Panics as [`mpp_pending`] does.
#[must_use]
pub fn mpp_pending_for(profile: &str, process_uid: &str) -> PendingApproval {
    let now = crate::timefmt::now_unix_ms().expect("test clock");
    bind_mpp_entry(
        PendingApproval::new_mpp_charge_pending(
            [0; 32],
            [0x22; 32],
            profile.to_owned(),
            "stellar:testnet".to_owned(),
            "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
            "mcp".to_owned(),
            "merchant".to_owned(),
            "tools/charge".to_owned(),
            "1000000".to_owned(),
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM".to_owned(),
            "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
            now / 1000 + 3600,
            1100,
            process_uid.to_owned(),
            60_000,
        )
        .expect("valid MPP test entry"),
    )
}

/// Character ranges refused at input and escaped at display, including all Cf ranges.
pub const MEMO_CONTROL_RANGES: &[(u32, u32)] = &[
    (0, 0x1f),
    (0x7f, 0x9f),
    (0xad, 0xad),
    (0x600, 0x605),
    (0x61c, 0x61c),
    (0x6dd, 0x6dd),
    (0x70f, 0x70f),
    (0x890, 0x891),
    (0x8e2, 0x8e2),
    (0x180e, 0x180e),
    (0x200b, 0x200f),
    (0x2028, 0x202e),
    (0x2060, 0x2064),
    (0x2066, 0x206f),
    (0xfeff, 0xfeff),
    (0xfff9, 0xfffb),
    (0x110bd, 0x110bd),
    (0x110cd, 0x110cd),
    (0x13430, 0x1343f),
    (0x1bca0, 0x1bca3),
    (0x1d173, 0x1d17a),
    (0xe0001, 0xe0001),
    (0xe0020, 0xe007f),
];

/// A resolved rule with distinct ordered signers, policies and authorization ids.
#[must_use]
pub fn rule_proposal_snapshot() -> super::ContextRuleProposalSnapshot {
    use super::{
        ContextRuleProposalSnapshot, RuleProposalContextType, RuleProposalPolicy,
        RuleProposalSigner,
    };
    let contract = stellar_strkey::Contract([0; 32]).to_string().to_string();
    ContextRuleProposalSnapshot::new(
        RuleProposalContextType::CallContract {
            contract: contract.clone(),
        },
        "fixture-rule".to_owned(),
        Some(100),
        vec![
            RuleProposalSigner::delegated(
                stellar_strkey::ed25519::PublicKey([1; 32])
                    .to_string()
                    .to_string(),
                true,
            ),
            RuleProposalSigner::external(contract.clone(), vec![1, 2, 3], false),
        ],
        vec![
            RuleProposalPolicy::new(contract, "AAAAAwAAAAE".to_owned()),
            RuleProposalPolicy::new(
                stellar_strkey::Contract([2; 32]).to_string().to_string(),
                "AAAAAwAAAAI".to_owned(),
            ),
        ],
        vec![1, 2],
        false,
        false,
    )
}

/// Independent mutations of every snapshot field, including optional values and order.
#[must_use]
pub fn rule_proposal_mutations() -> Vec<(&'static str, super::ContextRuleProposalSnapshot)> {
    use super::{ContextRuleProposalSnapshot, RuleProposalContextType, RuleProposalSignerKind};
    type Mutation = (&'static str, fn(&mut ContextRuleProposalSnapshot));
    let mutations: &[Mutation] = &[
        ("version", |s| s.snapshot_version += 1),
        ("default context", |s| {
            s.context_type = RuleProposalContextType::Default
        }),
        ("call contract", |s| {
            s.context_type = RuleProposalContextType::CallContract {
                contract: stellar_strkey::Contract([3; 32]).to_string().to_string(),
            }
        }),
        ("create contract", |s| {
            s.context_type = RuleProposalContextType::CreateContract {
                wasm_hash_hex: "00".repeat(32),
            }
        }),
        ("wasm hash", |s| {
            s.context_type = RuleProposalContextType::CreateContract {
                wasm_hash_hex: "01".repeat(32),
            }
        }),
        ("name", |s| s.name.push('x')),
        ("expiry absent", |s| s.valid_until = None),
        ("expiry value", |s| s.valid_until = Some(101)),
        ("signer kind", |s| {
            s.signers[0].kind = RuleProposalSignerKind::External
        }),
        ("address", |s| {
            s.signers[0].address = Some(
                stellar_strkey::ed25519::PublicKey([3; 32])
                    .to_string()
                    .to_string(),
            )
        }),
        ("address absent", |s| s.signers[0].address = None),
        ("address empty", |s| {
            s.signers[1].address = Some(String::new())
        }),
        ("verifier", |s| {
            s.signers[1].verifier = Some(stellar_strkey::Contract([3; 32]).to_string().to_string())
        }),
        ("verifier absent", |s| s.signers[1].verifier = None),
        ("verifier empty", |s| {
            s.signers[0].verifier = Some(String::new())
        }),
        ("public key", |s| {
            s.signers[1].pubkey_data = Some(vec![4, 5, 6])
        }),
        ("public key absent", |s| s.signers[1].pubkey_data = None),
        ("public key empty", |s| {
            s.signers[0].pubkey_data = Some(vec![])
        }),
        ("proposer", |s| s.signers[0].is_proposer = false),
        ("signer order", |s| s.signers.swap(0, 1)),
        ("signer count", |s| {
            s.signers.pop();
        }),
        ("policy address", |s| {
            s.policies[0].policy_address = stellar_strkey::Contract([3; 32]).to_string().to_string()
        }),
        ("policy params", |s| {
            s.policies[0].params_xdr_b64 = "AAAAAwAAAAM".to_owned()
        }),
        ("policy order", |s| s.policies.swap(0, 1)),
        ("policy count", |s| {
            s.policies.pop();
        }),
        ("first id", |s| s.auth_rule_ids[0] = 3),
        ("second id", |s| s.auth_rule_ids[1] = 3),
        ("id order", |s| s.auth_rule_ids.swap(0, 1)),
        ("id count", |s| {
            s.auth_rule_ids.pop();
        }),
        ("mutable verifier", |s| s.accept_mutable_verifier = true),
        ("unknown verifier", |s| s.accept_unknown_verifier = true),
        ("both flags", |s| {
            s.accept_mutable_verifier = true;
            s.accept_unknown_verifier = true;
        }),
    ];
    mutations
        .iter()
        .map(|(name, mutate)| {
            let mut snapshot = rule_proposal_snapshot();
            mutate(&mut snapshot);
            (*name, snapshot)
        })
        .collect()
}

/// A pending rule whose digest agrees with its displayed terms.
///
/// # Panics
///
/// Panics if the fixture is invalid or the clock is unavailable.
#[must_use]
pub fn rule_proposal_pending() -> PendingApproval {
    PendingApproval::new_rule_proposal_pending(
        stellar_strkey::Contract([0; 32]).to_string().to_string(),
        crate::profile::caip2::TESTNET_PASSPHRASE.to_owned(),
        "stellar:testnet".to_owned(),
        rule_proposal_snapshot(),
        "fixture summary".to_owned(),
        "1000".to_owned(),
        60_000,
    )
    .expect("valid rule fixture")
}

/// A well-formed version 1 presence receipt with fixed bytes. It holds the
/// fixture credential's assertion over a fixed challenge at the loopback
/// origin. It is issued 5 s after `base_ms`, verified at 6 s and expires at
/// 65 s.
#[cfg(test)]
pub(crate) fn fixed_presence_receipt(base_ms: u64) -> super::presence::PresenceReceipt {
    use base64::Engine as _;
    use stellar_agent_test_support::webauthn::{FLAG_UP, FLAG_UV, fixture_authenticator};
    let origin = super::presence::presence_origin(4100);
    let assertion = fixture_authenticator().assert(
        [7; 32],
        &origin,
        super::presence::PRESENCE_RP_ID,
        FLAG_UP | FLAG_UV,
        1,
    );
    serde_json::from_value(serde_json::json!({
        "version": 1,
        "request_id": "00000000-0000-4000-8000-000000000001",
        "random_b64url": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([1; 32]),
        "policy_sequence": 7,
        "policy_digest_hex": "ab".repeat(32),
        "policy_owner_hex": "09".repeat(32),
        "expected_origin": origin,
        "issued_at_unix_ms": base_ms + 5_000,
        "expires_at_unix_ms": base_ms + 65_000,
        "verified_at_unix_ms": base_ms + 6_000,
        "assertion": {
            "credential_id": assertion.credential_id,
            "authenticator_data": assertion.authenticator_data,
            "client_data_json": assertion.client_data_json,
            "signature_compact": assertion.signature_compact,
        },
    }))
    .expect("fixed presence receipt")
}

/// Extracts the error code string from an expected `Err(WalletError)`.
#[cfg(test)]
pub(super) fn error_code<T: std::fmt::Debug>(
    result: Result<T, crate::error::WalletError>,
) -> String {
    result
        .expect_err("expected WalletError refusal")
        .code()
        .to_owned()
}

#[cfg(test)]
pub(crate) mod intent {
    use super::super::intent::ClassicIntent;
    use serde::Deserialize;

    pub(crate) const VECTORS: [&str; 7] = [
        include_str!("intent/vectors/pay_native_memo_none.json"),
        include_str!("intent/vectors/pay_issued_muxed_memo_text.json"),
        include_str!("intent/vectors/create_account_memo_id.json"),
        include_str!("intent/vectors/trustline_removal_memo_hash.json"),
        include_str!("intent/vectors/trustline_unlimited_memo_return.json"),
        include_str!("intent/vectors/claim_native_memo_none.json"),
        include_str!("intent/vectors/claim_issued_memo_text.json"),
    ];

    #[derive(Deserialize)]
    pub(crate) struct Vector {
        pub(crate) name: String,
        pub(crate) intent: ClassicIntent,
        pub(crate) canonical_hex: String,
        pub(crate) digest_hex: String,
    }
    pub(crate) fn vectors() -> Vec<Vector> {
        VECTORS
            .iter()
            .map(|text| serde_json::from_str(text).expect("valid named intent vector"))
            .collect()
    }
    pub(crate) fn fixture(name: &str) -> ClassicIntent {
        vectors()
            .into_iter()
            .find(|v| v.name == name)
            .expect("valid named intent vector")
            .intent
    }
}
