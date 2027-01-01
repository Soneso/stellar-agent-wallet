//! Reads a claimable balance and the trustline that a claim credits.
//!
//! [`stellar_agent_network`] decodes the answers within the limits of
//! `stellar_agent_xdr_limits::untrusted_decode_limits` and refuses an answer
//! for another key.

use stellar_agent_core::error::{ValidationError, WalletError};
use stellar_agent_network::StellarRpcClient;
use stellar_agent_network::account::extract_trustline_liabilities;
use stellar_agent_network::{Asset, payment::payer_line};
use stellar_xdr::{
    ClaimableBalanceEntry, ClaimableBalanceId, Hash, TrustLineAsset, TrustLineEntry,
};

use crate::error::ClaimError;
use crate::id::BalanceId;

/// Fetches the claimable balance `id`.
///
/// # Errors
///
/// - [`ClaimError::BalanceNotFound`] when the ledger holds no such entry. A
///   claim deletes the entry, so a claimed balance looks like an unknown id.
/// - [`ClaimError::Wallet`] with the network error when the read fails, or
///   with `protocol.xdr_codec_failed` when the answer does not decode or is
///   not exactly the requested balance.
pub async fn fetch_claimable_balance_entry(
    client: &StellarRpcClient,
    id: &BalanceId,
) -> Result<ClaimableBalanceEntry, ClaimError> {
    stellar_agent_network::fetch_claimable_balance_entry(
        client,
        &ClaimableBalanceId::ClaimableBalanceIdTypeV0(Hash(id.hash())),
    )
    .await
    .map_err(WalletError::from)?
    .ok_or(ClaimError::BalanceNotFound)
}

/// The trustline facts that [`crate::preview::check_trustline`] needs.
///
/// Without a trustline, `exists` is `false` and the other fields are zero or
/// `false`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrustlineState {
    /// Whether the account has the trustline.
    pub exists: bool,
    /// Whether the issuer has fully authorized it.
    pub authorized: bool,
    /// The limit, in stroops.
    pub limit: i64,
    /// The balance, in stroops.
    pub balance: i64,
    /// The amount reserved for open buy offers, in stroops.
    pub buying_liabilities: i64,
}

impl TrustlineState {
    const ABSENT: Self = Self {
        exists: false,
        authorized: false,
        limit: 0,
        balance: 0,
        buying_liabilities: 0,
    };
}

/// `AUTHORIZED_FLAG` of the XDR enum `TrustLineFlags`.
const AUTHORIZED_FLAG: u32 = 1;

/// Fetches the trustline of `account` for `(code, issuer)`.
///
/// A missing trustline is not an error: the state has `exists: false` and the
/// entry is `None`. The caller refuses it with
/// [`crate::preview::check_trustline`]. The raw entry carries what the
/// comparison with a second endpoint needs.
///
/// # Errors
///
/// Returns [`ClaimError::Wallet`] with:
/// - [`ValidationError::AddressInvalid`] when `account` or `issuer` is not a
///   G-strkey
/// - [`ValidationError::AssetInvalid`] when `code` is empty or longer than 12
///   bytes
/// - the network error when the read fails
/// - `protocol.xdr_codec_failed` when the answer does not decode or is not
///   exactly the requested trustline
pub async fn fetch_trustline_state(
    client: &StellarRpcClient,
    account: &str,
    code: &str,
    issuer: &str,
) -> Result<(TrustlineState, Option<TrustLineEntry>), ClaimError> {
    stellar_strkey::ed25519::PublicKey::from_string(account)
        .map_err(|_| WalletError::Validation(ValidationError::address_argument("account")))?;
    let asset = code_issuer_to_trust_line_asset(code, issuer)?;
    let entry = stellar_agent_network::fetch_trustline_entry(client, account, &asset).await?;
    let state = entry
        .as_ref()
        .map_or(TrustlineState::ABSENT, TrustlineState::from_entry);
    Ok((state, entry))
}

impl TrustlineState {
    fn from_entry(entry: &TrustLineEntry) -> Self {
        Self {
            exists: true,
            authorized: entry.flags & AUTHORIZED_FLAG != 0,
            limit: entry.limit,
            balance: entry.balance,
            buying_liabilities: extract_trustline_liabilities(entry).0,
        }
    }
}

/// Runs the guards of [`crate::preview`], and returns the trustline of an issued
/// asset for the comparison with a second endpoint.
///
/// For XLM, and when `source` issues the asset, it reads no trustline and
/// returns `None`: an issuer receives its own asset without one.
///
/// Build `preview` for the same `source`: the claimant and predicate checks
/// read only the preview. Check the network and the readiness of `client`
/// first, because this function does not.
///
/// # Errors
///
/// Returns the first refusal in this order: claimant, predicate, trustline
/// read, trustline state. The first two need no request.
pub async fn guard_claim(
    client: &StellarRpcClient,
    source: &str,
    preview: &crate::preview::ClaimPreview,
) -> Result<Option<TrustLineEntry>, ClaimError> {
    use crate::preview::{check_trustline, require_claimant, require_predicate_satisfied};
    require_claimant(preview)?;
    require_predicate_satisfied(preview)?;
    if let (Some(code), Some(issuer)) = (
        preview.asset_code.as_deref(),
        preview.asset_issuer.as_deref(),
    ) {
        let asset = Asset::Credit {
            code: code.to_owned(),
            issuer: issuer.to_owned(),
        };
        if payer_line(&asset, source).is_none() {
            return Ok(None);
        }
        let (state, entry) = fetch_trustline_state(client, source, code, issuer).await?;
        check_trustline(&state, Some(code), Some(issuer), preview.amount_stroops)?;
        Ok(entry)
    } else {
        Ok(None)
    }
}

/// Builds the asset of the trustline key.
///
/// It checks `issuer` and `code` itself, so that bad input gets a
/// `validation.*` code.
fn code_issuer_to_trust_line_asset(code: &str, issuer: &str) -> Result<TrustLineAsset, ClaimError> {
    stellar_strkey::ed25519::PublicKey::from_string(issuer)
        .map_err(|_| WalletError::Validation(ValidationError::address_argument("issuer")))?;

    let code_bytes = code.as_bytes();
    if code_bytes.is_empty() || code_bytes.len() > 12 {
        return Err(ClaimError::Wallet(WalletError::Validation(
            ValidationError::AssetInvalid {
                field: "code".into(),
            },
        )));
    }

    let asset = Asset::Credit {
        code: code.to_owned(),
        issuer: issuer.to_owned(),
    };
    Ok(asset.to_xdr_trust_line_asset()?)
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only"
    )]

    use serde_json::json;
    use stellar_agent_test_support::EchoIdResponder;
    use stellar_xdr::{
        AccountId as XdrAccountId, AlphaNum4, Asset, AssetCode4, ClaimPredicate,
        ClaimableBalanceEntry as XdrClaimableBalanceEntry, ClaimableBalanceEntryExt, Claimant,
        ClaimantV0, LedgerEntryData, LedgerKey, LedgerKeyClaimableBalance, LedgerKeyTrustLine,
        Limits, PublicKey as XdrPublicKey, TrustLineEntryExt, Uint256 as XdrUint256, VecM,
        WriteXdr,
    };
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer};

    use super::*;

    const CLAIMANT_G: &str = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";
    const ISSUER_G: &str = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN";

    fn g_account_id(g: &str) -> XdrAccountId {
        let pk = stellar_strkey::ed25519::PublicKey::from_string(g).unwrap();
        XdrAccountId(XdrPublicKey::PublicKeyTypeEd25519(XdrUint256(pk.0)))
    }

    fn ledger_key_xdr(key: &LedgerKey) -> String {
        key.to_xdr_base64(Limits::none()).unwrap()
    }

    fn claimable_balance_key_xdr(id: &BalanceId) -> String {
        let key = LedgerKey::ClaimableBalance(LedgerKeyClaimableBalance {
            balance_id: ClaimableBalanceId::ClaimableBalanceIdTypeV0(Hash(id.hash())),
        });
        ledger_key_xdr(&key)
    }

    // ─── fetch_claimable_balance_entry: hit ───────────────────────────────

    #[tokio::test]
    async fn claim_fetch_rejects_another_internal_id() {
        for asset in [
            Asset::Native,
            Asset::CreditAlphanum4(AlphaNum4 {
                asset_code: AssetCode4(*b"USDC"),
                issuer: g_account_id(ISSUER_G),
            }),
        ] {
            let id = BalanceId::parse(&"ab".repeat(32)).unwrap();
            let entry = XdrClaimableBalanceEntry {
                balance_id: ClaimableBalanceId::ClaimableBalanceIdTypeV0(Hash([99; 32])),
                claimants: VecM::try_from(vec![Claimant::ClaimantTypeV0(ClaimantV0 {
                    destination: g_account_id(CLAIMANT_G),
                    predicate: ClaimPredicate::Unconditional,
                })])
                .unwrap(),
                asset,
                amount: 42,
                ext: ClaimableBalanceEntryExt::V0,
            };
            let server = MockServer::start().await;
            Mock::given(method("POST")).respond_with(EchoIdResponder::new(json!({"entries": [{"key": claimable_balance_key_xdr(&id), "xdr": LedgerEntryData::ClaimableBalance(entry).to_xdr_base64(Limits::none()).unwrap(), "lastModifiedLedgerSeq": 1}], "latestLedger": 1}))).mount(&server).await;
            let client = StellarRpcClient::new(&server.uri()).unwrap();
            assert_eq!(
                fetch_claimable_balance_entry(&client, &id)
                    .await
                    .unwrap_err()
                    .code(),
                "protocol.xdr_codec_failed"
            );
        }
    }

    #[tokio::test]
    async fn fetch_entry_hit_returns_entry() {
        let id = BalanceId::parse(&"ab".repeat(32)).unwrap();
        let key_xdr = claimable_balance_key_xdr(&id);

        let entry = XdrClaimableBalanceEntry {
            balance_id: ClaimableBalanceId::ClaimableBalanceIdTypeV0(Hash(id.hash())),
            claimants: VecM::try_from(vec![Claimant::ClaimantTypeV0(ClaimantV0 {
                destination: g_account_id(CLAIMANT_G),
                predicate: ClaimPredicate::Unconditional,
            })])
            .unwrap(),
            asset: Asset::Native,
            amount: 100_000_000,
            ext: ClaimableBalanceEntryExt::V0,
        };
        let entry_xdr = LedgerEntryData::ClaimableBalance(entry.clone())
            .to_xdr_base64(Limits::none())
            .unwrap();

        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/"))
            .respond_with(EchoIdResponder::new(json!({
                "entries": [
                    {"key": key_xdr, "xdr": entry_xdr, "lastModifiedLedgerSeq": 1}
                ],
                "latestLedger": 1
            })))
            .mount(&mock_server)
            .await;

        let client = StellarRpcClient::new(&mock_server.uri()).unwrap();
        let fetched = fetch_claimable_balance_entry(&client, &id).await.unwrap();
        assert_eq!(fetched.amount, 100_000_000);
        assert_eq!(fetched.claimants.len(), 1);
    }

    // ─── fetch_claimable_balance_entry: miss ──────────────────────────────

    #[tokio::test]
    async fn fetch_entry_miss_returns_balance_not_found() {
        let id = BalanceId::parse(&"cd".repeat(32)).unwrap();

        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/"))
            .respond_with(EchoIdResponder::new(json!({
                "entries": [],
                "latestLedger": 1
            })))
            .mount(&mock_server)
            .await;

        let client = StellarRpcClient::new(&mock_server.uri()).unwrap();
        let err = fetch_claimable_balance_entry(&client, &id)
            .await
            .expect_err("empty entries must be BalanceNotFound");
        assert_eq!(err.code(), "claim.balance_not_found");
    }

    // ─── fetch_claimable_balance_entry: garbage XDR ───────────────────────

    #[tokio::test]
    async fn fetch_entry_garbage_xdr_returns_wallet_error() {
        let id = BalanceId::parse(&"ef".repeat(32)).unwrap();
        let key_xdr = claimable_balance_key_xdr(&id);

        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/"))
            .respond_with(EchoIdResponder::new(json!({
                "entries": [
                    {"key": key_xdr, "xdr": "AAAA_NOT_VALID_XDR====", "lastModifiedLedgerSeq": 1}
                ],
                "latestLedger": 1
            })))
            .mount(&mock_server)
            .await;

        let client = StellarRpcClient::new(&mock_server.uri()).unwrap();
        let err = fetch_claimable_balance_entry(&client, &id)
            .await
            .expect_err("garbage XDR must be an error");
        assert_eq!(err.code(), "protocol.xdr_codec_failed");
    }

    // ─── fetch_trustline_state: hit ────────────────────────────────────────

    #[tokio::test]
    async fn fetch_trustline_hit_authorized() {
        let asset = code_issuer_to_trust_line_asset("USDC", ISSUER_G).unwrap();
        let key = LedgerKey::Trustline(LedgerKeyTrustLine {
            account_id: g_account_id(CLAIMANT_G),
            asset: asset.clone(),
        });
        let key_xdr = ledger_key_xdr(&key);

        let tl = TrustLineEntry {
            account_id: g_account_id(CLAIMANT_G),
            asset,
            balance: 10_000_000,
            limit: 100_000_000,
            flags: AUTHORIZED_FLAG,
            ext: TrustLineEntryExt::V0,
        };
        let tl_xdr = LedgerEntryData::Trustline(tl.clone())
            .to_xdr_base64(Limits::none())
            .unwrap();

        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/"))
            .respond_with(EchoIdResponder::new(json!({
                "entries": [
                    {"key": key_xdr, "xdr": tl_xdr, "lastModifiedLedgerSeq": 1}
                ],
                "latestLedger": 1
            })))
            .mount(&mock_server)
            .await;

        let client = StellarRpcClient::new(&mock_server.uri()).unwrap();
        let (state, entry) = fetch_trustline_state(&client, CLAIMANT_G, "USDC", ISSUER_G)
            .await
            .unwrap();
        assert!(state.exists);
        assert!(state.authorized);
        assert_eq!(state.limit, 100_000_000);
        assert_eq!(state.balance, 10_000_000);
        // The raw entry is the one the state was projected from.
        let entry = entry.expect("a present trustline returns its raw entry");
        assert_eq!(entry, tl);
        assert!(matches!(entry.asset, TrustLineAsset::CreditAlphanum4(_)));
        assert!(matches!(
            code_issuer_to_trust_line_asset("LONGASSET123", ISSUER_G).unwrap(),
            TrustLineAsset::CreditAlphanum12(_)
        ));
        assert_eq!(TrustlineState::from_entry(&entry), state);
    }

    #[tokio::test]
    async fn fetch_trustline_hit_not_authorized() {
        let asset = code_issuer_to_trust_line_asset("USDC", ISSUER_G).unwrap();
        let key = LedgerKey::Trustline(LedgerKeyTrustLine {
            account_id: g_account_id(CLAIMANT_G),
            asset: asset.clone(),
        });
        let key_xdr = ledger_key_xdr(&key);

        let tl = TrustLineEntry {
            account_id: g_account_id(CLAIMANT_G),
            asset,
            balance: 0,
            limit: 100_000_000,
            flags: 0,
            ext: TrustLineEntryExt::V0,
        };
        let tl_xdr = LedgerEntryData::Trustline(tl)
            .to_xdr_base64(Limits::none())
            .unwrap();

        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/"))
            .respond_with(EchoIdResponder::new(json!({
                "entries": [
                    {"key": key_xdr, "xdr": tl_xdr, "lastModifiedLedgerSeq": 1}
                ],
                "latestLedger": 1
            })))
            .mount(&mock_server)
            .await;

        let client = StellarRpcClient::new(&mock_server.uri()).unwrap();
        let (state, entry) = fetch_trustline_state(&client, CLAIMANT_G, "USDC", ISSUER_G)
            .await
            .unwrap();
        assert!(state.exists);
        assert!(!state.authorized);
        assert_eq!(TrustlineState::from_entry(&entry.unwrap()), state);
    }

    // ─── fetch_trustline_state: miss ───────────────────────────────────────

    #[tokio::test]
    async fn fetch_trustline_miss_returns_absent_state() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/"))
            .respond_with(EchoIdResponder::new(json!({
                "entries": [],
                "latestLedger": 1
            })))
            .mount(&mock_server)
            .await;

        let client = StellarRpcClient::new(&mock_server.uri()).unwrap();
        let (state, entry) = fetch_trustline_state(&client, CLAIMANT_G, "USDC", ISSUER_G)
            .await
            .unwrap();
        assert!(entry.is_none());
        assert!(!state.exists);
        assert!(!state.authorized);
        assert_eq!(state.limit, 0);
        assert_eq!(state.balance, 0);
    }

    // ─── fetch_trustline_state: invalid inputs ─────────────────────────────

    #[tokio::test]
    async fn fetch_trustline_invalid_account_returns_wallet_error() {
        let mock_server = MockServer::start().await;
        let client = StellarRpcClient::new(&mock_server.uri()).unwrap();
        let err = fetch_trustline_state(&client, "not-a-g-address", "USDC", ISSUER_G)
            .await
            .expect_err("invalid account must be rejected");
        assert_eq!(err.code(), "validation.address_invalid");
        let issuer_err = fetch_trustline_state(&client, CLAIMANT_G, "USDC", "not-an-issuer")
            .await
            .expect_err("invalid issuer must be rejected");
        assert_eq!(issuer_err.code(), "validation.address_invalid");
    }

    #[tokio::test]
    async fn fetch_trustline_empty_code_returns_wallet_error() {
        let mock_server = MockServer::start().await;
        let client = StellarRpcClient::new(&mock_server.uri()).unwrap();
        let err = fetch_trustline_state(&client, CLAIMANT_G, "", ISSUER_G)
            .await
            .expect_err("empty code must be rejected");
        assert_eq!(err.code(), "validation.asset_invalid");
    }

    #[tokio::test]
    async fn fetch_trustline_code_too_long_returns_wallet_error() {
        let mock_server = MockServer::start().await;
        let client = StellarRpcClient::new(&mock_server.uri()).unwrap();
        let err = fetch_trustline_state(&client, CLAIMANT_G, "TOOLONGASSETCODE", ISSUER_G)
            .await
            .expect_err("13-char code must be rejected");
        assert_eq!(err.code(), "validation.asset_invalid");
    }
}
