//! Account limits under a primary that answers differently after the witness.
//!
//! Each case compares the source account with the second endpoint, and only
//! then changes the primary's account answer.

use super::*;
use crate::checked::resolve::accounting_tests::Evidence;
use crate::checked::resolve::soroban_tests::COVERAGE_LEAD_MS;
use crate::cross_check::CrossCheckWitness;
use crate::operation_entry::{begin_canonical_attempt, next_attempt_link};
use crate::policy_state::{DomainBinding, NativeReservation, OperationHandle};
use stellar_agent_core::approval::IntentAsset;
use stellar_agent_core::cross_check::WitnessEntry;
use stellar_agent_core::policy::DenyReason;
use stellar_agent_core::sac_payment::SacPaymentContext;
use stellar_agent_core::{BASE_RESERVE_STROOPS, DEFAULT_CLASSIC_FEE_STROOPS};
use stellar_xdr::{LedgerEntryData, LedgerKey, Limits, ReadXdr as _, WriteXdr as _};

/// The native balance both endpoints report for the witness.
const CONFIRMED: i64 = 100_000_000_000;
/// What the primary alone adds to the balance after the witness.
const LATER_CREDIT: i64 = 50_000_000_000;
/// The native fee of a classic [`ClassicCase`].
const FEE: i64 = DEFAULT_CLASSIC_FEE_STROOPS as i64;
/// The amount a [`ClassicCase`] pays to a G address.
const AMOUNT: i64 = 10;
/// The ledger of every honest answer.
const LEDGER: u32 = 100;
/// The later ledger that only the primary claims.
const CLAIMED_LEDGER: u32 = 200;
/// A ledger between [`LEDGER`] and [`CLAIMED_LEDGER`].
const RELEASE_LEDGER: u32 = 150;

/// The operation of one row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Action {
    Pay,
    ContractPay,
    Claim,
    Trustline,
    Create,
}

impl Action {
    const ALL: [Self; 5] = [
        Self::Pay,
        Self::ContractPay,
        Self::Claim,
        Self::Trustline,
        Self::Create,
    ];

    fn consumer(self) -> CheckedConsumer {
        match self {
            Self::Pay | Self::ContractPay => CheckedConsumer::McpPay,
            Self::Claim => CheckedConsumer::McpClaim,
            Self::Trustline => CheckedConsumer::McpTrustline,
            Self::Create => CheckedConsumer::McpCreateAccount,
        }
    }

    /// The native balance after the operation, of the confirmed balance.
    fn balance_after(self) -> i64 {
        CONFIRMED
            - match self {
                Self::Pay => AMOUNT + FEE,
                Self::Create => THRESHOLD_AMOUNT + FEE,
                Self::ContractPay => THRESHOLD_AMOUNT + i64::from(CONTRACT_RESOURCE_FEE) + FEE,
                Self::Claim | Self::Trustline => FEE,
            }
    }

    /// The account's reserve after the operation: two base reserves, and one
    /// more for a new trustline.
    fn reserve(self) -> i64 {
        BASE_RESERVE_STROOPS * if self == Self::Trustline { 3 } else { 2 }
    }

    /// The `minimum_reserve` that the confirmed account misses by `short`
    /// stroops, with its refusal.
    fn minimum_reserve(self, short: i64) -> (AccountLimit, DenyReason) {
        let margin = self.balance_after() - self.reserve() + short;
        (
            AccountLimit::MinimumReserve(margin),
            DenyReason::MinimumReserveBreached {
                reserve_required_stroops: i128::from(self.balance_after() + short),
                balance_stroops: i128::from(CONFIRMED),
            },
        )
    }

    /// The `balance_floor` that the confirmed account misses by `short`
    /// stroops, with its refusal.
    fn balance_floor(self, short: i64) -> (AccountLimit, DenyReason) {
        let minimum = self.balance_after() + short;
        (
            AccountLimit::BalanceFloor(minimum),
            DenyReason::AccountFloorRefused {
                min_stroops: i128::from(minimum),
                balance_after_stroops: i128::from(self.balance_after()),
            },
        )
    }

    async fn case(self, name: &str, options: ClassicCaseOptions) -> LimitCase {
        let case = ClassicCase::new_with(
            name,
            Caip2::Testnet,
            self.consumer(),
            |f| Ok(checked(f)),
            ClassicCaseOptions {
                contract_cap: (self == Self::ContractPay)
                    .then_some(CONTRACT_RESOURCE_FEE + DEFAULT_CLASSIC_FEE_STROOPS),
                witnessed_creation: self == Self::Create,
                ..options
            },
        )
        .await
        .unwrap();
        case._clock.set(case.now - COVERAGE_LEAD_MS);
        case.store
            .record_and_persist(case.f.profile(), &[])
            .unwrap();
        case._clock.set(case.now);
        let handle = case.open("limit");
        LimitCase {
            case,
            handle,
            sac: SacPaymentContext::new(Caip2::Testnet, IntentAsset::Native).unwrap(),
        }
    }
}

/// A case whose window holds the open operation to sign.
struct LimitCase {
    case: ClassicCase<Testnet>,
    handle: OperationHandle,
    sac: SacPaymentContext,
}

impl LimitCase {
    /// The primary's account answers from here on: `credit` more native
    /// stroops, at `ledger`, with the `USD` trustline when `line`.
    async fn later(&self, credit: i64, ledger: u32, line: bool) {
        let source = self.case.source.source().to_owned();
        let honest = self.case.source.ledger_entries_result();
        let is_source = move |key: &serde_json::Value| {
            matches!(
                LedgerKey::from_xdr_base64(key.as_str().unwrap(), Limits::none()),
                Ok(LedgerKey::Account(key)) if key.account_id.to_string() == source
            )
        };
        let reads_source = is_source.clone();
        wiremock::Mock::given(move |request: &wiremock::Request| {
            let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
            body["method"] == "getLedgerEntries"
                && body["params"]["keys"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(&reads_source)
        })
        .respond_with(move |request: &wiremock::Request| {
            let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
            let answer = |key: &serde_json::Value| {
                let decoded = LedgerKey::from_xdr_base64(key.as_str().unwrap(), Limits::none());
                let data = match decoded.unwrap() {
                    LedgerKey::Account(_) => {
                        let entries = honest["entries"].as_array().unwrap();
                        let entry = entries.iter().find(|entry| entry["key"] == *key)?;
                        let data = LedgerEntryData::from_xdr_base64(
                            entry["xdr"].as_str().unwrap(),
                            Limits::none(),
                        );
                        let Ok(LedgerEntryData::Account(mut account)) = data else {
                            panic!("an account entry")
                        };
                        account.balance += credit;
                        LedgerEntryData::Account(account)
                    }
                    LedgerKey::Trustline(key) if line => {
                        LedgerEntryData::Trustline(stellar_xdr::TrustLineEntry {
                            account_id: key.account_id,
                            asset: key.asset,
                            balance: 0,
                            limit: i64::MAX,
                            flags: 1,
                            ext: stellar_xdr::TrustLineEntryExt::V0,
                        })
                    }
                    _ => return None,
                };
                Some(serde_json::json!({
                    "key": key,
                    "xdr": data.to_xdr_base64(Limits::none()).unwrap(),
                    "lastModifiedLedgerSeq": LEDGER,
                }))
            };
            let keys = body["params"]["keys"].as_array().unwrap();
            let entries: Vec<_> = keys.iter().filter_map(answer).collect();
            wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": body["id"],
                "result": {"entries": entries, "latestLedger": ledger},
            }))
        })
        .with_priority(1)
        .mount(&self.case._primary)
        .await
    }

    fn request(&self) -> TxSignRequest<'_, Testnet> {
        let mut request = self.case.request(Some(next_attempt_link(&self.handle)));
        request.sac_payment_context = Some(&self.sac);
        request
    }

    /// The refusal of `request`, which writes no authorization.
    async fn refusal(&self, request: TxSignRequest<'_, Testnet>) -> CheckedAuthorizationError {
        let before = std::fs::read(self.case.store.path()).unwrap();
        let error = resolve_canonical_tx_sign(request).await.unwrap_err();
        assert_eq!(std::fs::read(self.case.store.path()).unwrap(), before);
        error
    }

    /// Mints the authorization of `request`.
    async fn sign(&self, request: TxSignRequest<'_, Testnet>, label: &str) {
        let pending = resolve_canonical_tx_sign(request)
            .await
            .unwrap_or_else(|error| panic!("{label}: {error:?}"));
        let begun = begin_canonical_attempt(
            audit(&self.case.f).writer(),
            "attempt",
            &self.handle,
            &self.case.rebuilt.unsigned_envelope_b64,
            pending,
        );
        assert!(begun.is_ok(), "{label}: {:?}", begun.err());
    }

    /// Mints another native debit of `amounts`, which the window releases
    /// from [`RELEASE_LEDGER`] on.
    async fn open_debit(&self, amounts: NativeReservation) {
        let mut request = resolve_canonical_tx_sign(self.request())
            .await
            .unwrap()
            .inner
            .request;
        let DomainBinding::Transaction { tx_hash, .. } = &mut request.binding else {
            panic!("a transaction")
        };
        *tx_hash = [9; 32];
        request.operation = None;
        request.intent_digest = None;
        request.floor = None;
        request.native_reservation = Some(amounts);
        let profile = self.case.f.profile();
        self.case
            .store
            .mint_authorization(profile, &request)
            .unwrap();
        self.case.store.reseal_edited_for_test(profile, |wire| {
            wire["authorizations"][0]["native_release"] = serde_json::json!({
                "class": "settled",
                "bound": {"ledger": RELEASE_LEDGER},
                "commit_id": "01010101010101010101010101010101",
            });
        });
    }
}

fn denied(reason: DenyReason) -> CheckedAuthorizationError {
    CheckedAuthorizationError::PolicyDenied(Box::new(reason))
}

fn routed(limit: AccountLimit) -> ClassicCaseOptions {
    ClassicCaseOptions {
        routed_limit: Some(limit),
        ..Default::default()
    }
}

/// Runs the balance rows of one operation: a balance that only the later read
/// shows signs nothing, and a confirmed balance that suffices signs, whether
/// or not money arrived after the witness.
async fn balance_rows(action: Action) {
    for (kind, short, limit) in [
        (
            "reserve",
            1,
            Action::minimum_reserve as fn(Action, i64) -> _,
        ),
        ("reserve", 0, Action::minimum_reserve),
        ("floor", 1, Action::balance_floor),
        ("floor", 0, Action::balance_floor),
    ] {
        let label = format!("limit-{action:?}-{kind}-{short}").to_lowercase();
        let (limit, reason) = limit(action, short);
        let case = action.case(&label, routed(limit)).await;
        // Both endpoints agree first; then only the primary shows the credit.
        if short == 0 {
            drop(resolve_canonical_tx_sign(case.request()).await.unwrap());
            case.later(LATER_CREDIT, CLAIMED_LEDGER, false).await;
            case.sign(case.request(), &label).await;
        } else {
            let refusal = denied(reason);
            assert_eq!(case.refusal(case.request()).await, refusal, "{label}");
            case.later(LATER_CREDIT, CLAIMED_LEDGER, false).await;
            assert_eq!(case.refusal(case.request()).await, refusal, "{label}");
        }
    }
}

macro_rules! balance_rows {
    ($($name:ident => $action:ident),* $(,)?) => {$(
        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial(clock)]
        #[serial_test::serial]
        async fn $name() {
            balance_rows(Action::$action).await;
        }
    )*};
}
balance_rows! {
    a_payment_limit_decides_on_the_confirmed_balance => Pay,
    a_contract_payment_limit_decides_on_the_confirmed_balance => ContractPay,
    a_claim_limit_decides_on_the_confirmed_balance => Claim,
    a_trustline_limit_decides_on_the_confirmed_balance => Trustline,
    an_account_creation_limit_decides_on_the_confirmed_balance => Create,
}

/// A trustline that only the later read shows saves the new trustline no
/// reserve.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn an_unconfirmed_trustline_opens_one_reserve() {
    let (limit, reason) = Action::Trustline.minimum_reserve(1);
    let case = Action::Trustline.case("limit-line", routed(limit)).await;
    case.later(0, LEDGER, true).await;
    assert_eq!(case.refusal(case.request()).await, denied(reason));
}

/// An open debit that releases at a ledger only the primary claims still
/// counts.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn an_open_debit_counts_until_the_confirmed_ledger() {
    let debit = NativeReservation {
        debit_stroops: 40,
        fee_stroops: 10,
    };
    for action in Action::ALL {
        let (limit, _) = action.balance_floor(0);
        let label = format!("limit-debit-{action:?}").to_lowercase();
        let case = action.case(&label, routed(limit)).await;
        case.open_debit(debit).await;
        case.later(0, CLAIMED_LEDGER, false).await;
        assert_eq!(
            case.refusal(case.request()).await,
            denied(DenyReason::AccountFloorRefused {
                min_stroops: i128::from(action.balance_after()),
                balance_after_stroops: i128::from(action.balance_after())
                    - i128::from(debit.debit_stroops + debit.fee_stroops),
            }),
            "{label}"
        );
    }
}

/// A window that admits reads only from a ledger that the second endpoint has
/// not reached refuses `account.unread`.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn a_confirmed_ledger_below_the_admissible_floor_is_unread() {
    let (limit, _) = Action::Pay.balance_floor(0);
    let case = Action::Pay.case("limit-ledger", routed(limit)).await;
    case.later(0, CLAIMED_LEDGER, false).await;
    for (admissible, expected) in [
        (LEDGER, None),
        (RELEASE_LEDGER, Some(DenyReason::AccountUnread)),
    ] {
        case.case
            .store
            .reseal_edited_for_test(case.case.f.profile(), |wire| {
                wire["admissible_floor_ledger"] = admissible.into();
            });
        assert_eq!(
            resolve_canonical_tx_sign(case.request()).await.err(),
            expected.map(denied),
            "{admissible}"
        );
    }
}

/// Under a toolset the outer rule's limit decides on the same careful account.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn an_outer_limit_decides_on_the_confirmed_balance() {
    for (label, short, limit) in [
        (
            "limit-outer-reserve",
            1,
            Action::minimum_reserve as fn(Action, i64) -> _,
        ),
        ("limit-outer-floor", 1, Action::balance_floor),
        ("limit-outer-funded", 0, Action::balance_floor),
    ] {
        let (limit, reason) = limit(Action::Pay, short);
        let case = Action::Pay
            .case(
                label,
                ClassicCaseOptions {
                    restricted: true,
                    outer_limit: Some(limit),
                    ..Default::default()
                },
            )
            .await;
        let args = stellar_agent_core::envelope_decode::decode_authoritative_args(
            &case.case.rebuilt.unsigned_envelope_b64,
            "stellar_pay_commit",
        )
        .unwrap();
        let (restriction, _) =
            Evidence::counted_payment(&case.case.context, &args, case.case.now + 600_000);
        let mut request = case.request();
        request.restriction = Some(restriction);
        case.later(LATER_CREDIT, LEDGER, false).await;
        if short == 0 {
            case.sign(request, label).await;
        } else {
            assert_eq!(case.refusal(request).await, denied(reason), "{label}");
        }
    }
}

/// A witness of another transaction or host, or one without the source
/// account, refuses with its own code before the limit decides.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn a_foreign_witness_refuses_before_the_limit() {
    let (limit, reason) = Action::Pay.balance_floor(1);
    let case = Action::Pay.case("limit-witness", routed(limit)).await;
    let subject = case
        .case
        .rebuilt
        .cross_check
        .witness()
        .unwrap()
        .subject()
        .unwrap();
    let synthetic = |authority, subject| {
        CrossCheckWitness::for_crate_tests(
            authority,
            LEDGER,
            [3; 32],
            vec![WitnessEntry::SourceAccount],
        )
        .bound_for_crate_tests(subject)
    };
    let oracle = "https://oracle.example.invalid";
    let sourced =
        |witness: CrossCheckWitness| witness.source_for_crate_tests(&case.case.account, None);
    for (witness, expected) in [
        (sourced(synthetic(oracle, [9; 32])), P::WitnessSubject),
        (
            sourced(synthetic("https://rpc.example.invalid", subject)),
            P::WitnessSameHost,
        ),
        (
            sourced(synthetic("https://other.example.invalid", subject)),
            P::WitnessOracleUnbound,
        ),
        (synthetic(oracle, subject), P::WitnessRequired),
    ] {
        let mut request = case.request();
        request.witness = Some(&witness);
        assert_eq!(
            case.refusal(request).await,
            CheckedAuthorizationError::Refused(expected)
        );
    }
    let witness = sourced(synthetic(oracle, subject));
    let mut request = case.request();
    request.witness = Some(&witness);
    assert_eq!(case.refusal(request).await, denied(reason));
}
