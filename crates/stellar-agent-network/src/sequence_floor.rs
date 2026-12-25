//! Advisory confirmed-sequence tracking for account catch-up reads.
//!
//! [`SequenceFloorHook`] lets callers share confirmed sequence information
//! without making network, smart-account or DeFi code depend on MCP's tracker.
//!
//! [`fetch_account_with_sequence_catchup`] bounds the number of catch-up polls
//! and returns the last fetched account. It never fabricates a sequence number.
//! Account reads and hook execution can add time beyond the configured sleeps.
//! The deadline-bearing API bounds account reads; it does not time out the hook.

use std::time::Duration;

use stellar_agent_core::error::WalletError;
use tokio::time::Instant;

use crate::account::{AccountView, fetch_account};
use crate::builder::Asset;
use crate::client::StellarRpcClient;
use crate::operational::read_within_readiness_deadline;

/// Bound on catch-up polls once a build-time fetch observes a sequence below
/// the tracked floor.
const CATCHUP_MAX_POLLS: u32 = 5;

/// Delay between catch-up polls: at most five two-second sleeps.
/// The ten-second sleep budget excludes account reads and hook execution.
/// See [`fetch_account_with_sequence_catchup_within`] for deadline-bounded reads.
const CATCHUP_POLL_INTERVAL: Duration = Duration::from_secs(2);

/// Advisory bookkeeping for confirmed sequence floors.
///
/// Implementations must return promptly and must not fail the caller.
/// MCP's `TrackerHook` adapts its `SequenceFloorTracker` to this trait.
#[async_trait::async_trait]
pub trait SequenceFloorHook: Send + Sync {
    /// Returns the tracked floor for `account_id`, or `None` if no confirmed
    /// submit has been recorded for it in this process.
    async fn floor(&self, account_id: &str) -> Option<i64>;

    /// Records that `account_id`'s confirmed submit consumed
    /// `consumed_sequence`. Implementations must only ever advance a
    /// per-account floor, never regress it.
    async fn record_confirmed(&self, account_id: &str, consumed_sequence: i64);
}

/// Fetches account state and polls again when its sequence is below the hook's floor.
///
/// Catch-up returns the last fetched account after at most five additional
/// polls, even if its sequence remains below the floor.
/// With no hook or no recorded floor, it returns the first fetched account.
/// See `CATCHUP_POLL_INTERVAL` for the sleep budget and
/// [`fetch_account_with_sequence_catchup_within`] for deadline-bounded account reads.
///
/// # Errors
///
/// Propagates any [`WalletError`] from the initial or subsequent account reads.
pub async fn fetch_account_with_sequence_catchup(
    hook: Option<&dyn SequenceFloorHook>,
    client: &StellarRpcClient,
    account_id: &str,
    trustline_assets: &[Asset],
) -> Result<AccountView, WalletError> {
    fetch_account_with_sequence_catchup_using(
        hook,
        client,
        account_id,
        trustline_assets,
        CATCHUP_MAX_POLLS,
        CATCHUP_POLL_INTERVAL,
    )
    .await
}

/// [`fetch_account_with_sequence_catchup`] with caller-supplied poll count
/// and interval. Production goes through the wrapper above with the module
/// constants; tests inject millisecond-scale timing so the exhausted-window
/// path runs without real multi-second sleeps.
///
/// # Errors
///
/// Propagates any [`WalletError`] `fetch_account` returns.
pub async fn fetch_account_with_sequence_catchup_using(
    hook: Option<&dyn SequenceFloorHook>,
    client: &StellarRpcClient,
    account_id: &str,
    trustline_assets: &[Asset],
    max_polls: u32,
    poll_interval: Duration,
) -> Result<AccountView, WalletError> {
    catch_up(
        hook,
        client,
        account_id,
        trustline_assets,
        max_polls,
        poll_interval,
        None,
    )
    .await
}

/// [`fetch_account_with_sequence_catchup`] for the account read that
/// follows [`crate::operational::operational_check`], under the `deadline`
/// the check ran under.
///
/// Every account read runs under `deadline`. The catch-up window ends at
/// `deadline` as it ends after the last catch-up poll: a poll that would
/// start at or after `deadline` is not made, and the last-fetched value is
/// returned as-is.
///
/// # Errors
///
/// - `network.endpoint_not_ready` when an account read is still running at
///   `deadline`.
/// - Any other [`WalletError`] `fetch_account` returns.
pub async fn fetch_account_with_sequence_catchup_within(
    hook: Option<&dyn SequenceFloorHook>,
    client: &StellarRpcClient,
    account_id: &str,
    trustline_assets: &[Asset],
    deadline: Instant,
) -> Result<AccountView, WalletError> {
    catch_up(
        hook,
        client,
        account_id,
        trustline_assets,
        CATCHUP_MAX_POLLS,
        CATCHUP_POLL_INTERVAL,
        Some(deadline),
    )
    .await
}

/// The catch-up poll, every account read and the window bounded by
/// `deadline` when there is one.
async fn catch_up(
    hook: Option<&dyn SequenceFloorHook>,
    client: &StellarRpcClient,
    account_id: &str,
    trustline_assets: &[Asset],
    max_polls: u32,
    poll_interval: Duration,
    deadline: Option<Instant>,
) -> Result<AccountView, WalletError> {
    let read = || async {
        let read = fetch_account(client, account_id, trustline_assets);
        match deadline {
            Some(deadline) => read_within_readiness_deadline(deadline, read).await,
            None => read.await,
        }
    };
    let mut account = read().await?;

    let Some(hook) = hook else {
        return Ok(account);
    };
    let Some(floor) = hook.floor(account_id).await else {
        return Ok(account);
    };
    if account.sequence_number >= floor {
        return Ok(account);
    }

    for _ in 0..max_polls {
        if deadline.is_some_and(|deadline| Instant::now() + poll_interval >= deadline) {
            break;
        }
        tokio::time::sleep(poll_interval).await;
        account = read().await?;
        if account.sequence_number >= floor {
            break;
        }
    }
    Ok(account)
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
pub(crate) mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use std::collections::HashMap;
    use std::sync::Mutex;

    use stellar_agent_core::StellarAmount;
    use stellar_agent_core::profile::schema::Profile;
    use stellar_agent_test_support::sandbox::StateSandbox;
    use stellar_agent_test_support::xdr_fixtures::sac_payment_answer;
    use stellar_agent_test_support::{
        SignedTestEnvelope, StellarAgentHomeGuard, rpc_request_count,
    };
    use stellar_xdr::{Limits, Memo, ReadXdr as _, TransactionEnvelope, WriteXdr as _};

    use super::*;
    use crate::payment::{
        Mode, Operation, PayPreparation, Payment, PaymentSimulation, PreparationError, Transfer,
    };

    /// In-memory [`SequenceFloorHook`] for tests: a plain `HashMap` behind a
    /// `std::sync::Mutex`, matching the "brief, non-blocking lock" discipline
    /// the trait's docs require of implementations.
    pub(crate) struct FakeHook {
        floors: Mutex<HashMap<String, i64>>,
    }

    impl FakeHook {
        pub(crate) fn new() -> Self {
            Self {
                floors: Mutex::new(HashMap::new()),
            }
        }

        fn with_floor(account_id: &str, floor: i64) -> Self {
            let hook = Self::new();
            hook.floors
                .lock()
                .expect("lock")
                .insert(account_id.to_owned(), floor);
            hook
        }
    }

    #[async_trait::async_trait]
    impl SequenceFloorHook for FakeHook {
        async fn floor(&self, account_id: &str) -> Option<i64> {
            self.floors.lock().expect("lock").get(account_id).copied()
        }

        async fn record_confirmed(&self, account_id: &str, consumed_sequence: i64) {
            let mut floors = self.floors.lock().expect("lock");
            let entry = floors.entry(account_id.to_owned()).or_insert(0);
            if consumed_sequence > *entry {
                *entry = consumed_sequence;
            }
        }
    }

    async fn mount_account_at_sequence(
        mock_server: &wiremock::MockServer,
        address: &str,
        seq_num: i64,
        times: u64,
    ) {
        use stellar_agent_test_support::EchoIdResponder;
        use stellar_agent_test_support::xdr_fixtures::{
            account_entry_xdr_with_seq, account_ledger_key_xdr,
        };
        use wiremock::Mock;
        use wiremock::matchers::{method, path};

        Mock::given(method("POST"))
            .and(path("/"))
            .respond_with(EchoIdResponder::new(serde_json::json!({
                "entries": [
                    {
                        "key": account_ledger_key_xdr(address),
                        "xdr": account_entry_xdr_with_seq(address, 100_000_000_000, 0, seq_num),
                        "lastModifiedLedgerSeq": 100
                    }
                ],
                "latestLedger": 100
            })))
            .up_to_n_times(times)
            .mount(mock_server)
            .await;
    }

    const TEST_ADDRESS: &str = "GBZXN7PIRZGNMHGA7MUUUF4GWPY5AYPV6LY4UV2GL6VJGIQRXFDNMADI";

    /// The payer of the library tests below, and a ready endpoint that serves it
    /// at sequence 41 and runs a payment to a contract address.
    async fn contract_endpoint() -> (SignedTestEnvelope, wiremock::MockServer) {
        fn answer(request: &wiremock::Request) -> Option<serde_json::Value> {
            let body = request.body_json::<serde_json::Value>().ok()?;
            let method = body["method"].as_str()?;
            let result = sac_payment_answer(method, &body, 40_000, 100)?;
            Some(serde_json::json!({"jsonrpc": "2.0", "id": body["id"], "result": result}))
        }
        let payer = SignedTestEnvelope::builder([1; 32]).build();
        let rpc = wiremock::MockServer::start().await;
        crate::operation_entry::tests::serve_chain(&payer, &rpc, None, 41, "healthy").await;
        wiremock::Mock::given(|request: &wiremock::Request| answer(request).is_some())
            .respond_with(|request: &wiremock::Request| {
                wiremock::ResponseTemplate::new(200).set_body_json(answer(request))
            })
            .with_priority(1)
            .mount(&rpc)
            .await;
        (payer, rpc)
    }

    /// A standard testnet profile whose endpoint is `rpc`.
    fn profile_for(rpc: &wiremock::MockServer) -> Profile {
        let mut profile = Profile::builder_testnet("s", "a", "n", "a").build();
        profile.rpc_url = rpc.uri();
        profile
    }

    /// Prepares `pay` from `payer`, whose record holds the envelope `winner`
    /// makes of the prepared one. Returns the prepared envelope beside it.
    async fn prepare(
        payer: &str,
        rpc: &wiremock::MockServer,
        pay: Transfer<'_>,
        winner: impl FnOnce(&str) -> Option<String>,
    ) -> Result<(String, PaymentSimulation), PreparationError> {
        let profile = profile_for(rpc);
        PayPreparation::<PreparationError> {
            profile: &profile,
            context: &crate::NetworkContext::from_profile(&profile),
            source: payer,
            operation: Operation::Pay(pay),
        }
        .prepare(
            &StellarRpcClient::new(&rpc.uri()).unwrap(),
            crate::operational::readiness_deadline(),
            &FakeHook::new(),
            None,
            None,
            ("fee", None),
            |_, _, _| Ok(((), None)),
            std::future::ready(Ok(None)),
            async |_, _| Ok(()),
            async |(), _, _, _, _| Ok(((), None)),
            |_, xdr| {
                let winner = winner(&xdr);
                Ok((xdr, winner))
            },
        )
        .await
        .map(|(own, (), simulation)| (own, simulation))
    }

    /// The library functions a payment builds with refuse a contract address
    /// with a memo, also for a caller that runs none of the surface checks. An
    /// empty or malformed memo refuses as present, before any request. A
    /// contract intent refuses every other destination.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn payment_library_functions_refuse_a_contract_memo() {
        const MEMO: &str = "validation.contract_payment_memo_unsupported";
        let sandbox = StateSandbox::new().unwrap();
        let _home = StellarAgentHomeGuard::new(sandbox.path());
        let (payer, rpc) = contract_endpoint().await;
        let profile = profile_for(&rpc);
        let context = crate::NetworkContext::from_profile(&profile);
        let client = StellarRpcClient::new(&rpc.uri()).unwrap();
        let contract = format!("{}", stellar_strkey::Contract([2; 32]));
        let amount = StellarAmount::from_stroops(10);
        let plain = Payment {
            mode: Mode::Build,
            business_id: None,
            source: Some(payer.source()),
            destination: &contract,
            amount: "0.000001 XLM",
            asset: "native",
            fee: None,
            memo_text: None,
            memo_id: None,
            memo_hash_hex: None,
            memo_return_hex: None,
        };
        for payment in [
            Payment {
                memo_id: Some(7),
                ..plain
            },
            Payment {
                memo_text: Some(""),
                ..plain
            },
            Payment {
                memo_hash_hex: Some("not hex"),
                ..plain
            },
        ] {
            let inputs = payment.build_inputs(Asset::Native, amount);
            assert_eq!(inputs.err().unwrap().code(), MEMO, "inputs");
            let built = payment
                .build_unsigned_envelope(
                    &client,
                    &context,
                    &profile,
                    plain.build_inputs(Asset::Native, amount).unwrap(),
                    None,
                    (None, None),
                )
                .await;
            assert_eq!(built.err().unwrap().code(), MEMO, "build");
        }
        assert!(
            rpc.received_requests().await.unwrap().is_empty(),
            "a memo refuses before the source is read"
        );

        let transfer = |destination, memo| Transfer {
            destination,
            amount,
            asset: &Asset::Native,
            memo,
            policy: None,
        };
        let intent = transfer(payer.destination(), &Memo::None).contract_intent(
            &profile,
            payer.source(),
            crate::ClassicFeeChoice::ProfileDefault,
        );
        assert_eq!(
            intent.unwrap_err().code(),
            "validation.contract_payment_invalid",
            "a G address"
        );
        let memo = transfer(&contract, &Memo::Id(7));
        let prepared = prepare(payer.source(), &rpc, memo, |_| None).await;
        let Err(PreparationError::Ledger(refusal)) = prepared else {
            panic!("a preparation with a memo refuses");
        };
        assert_eq!(refusal.code(), MEMO, "prepare");
        assert_eq!(rpc_request_count(&rpc, "simulateTransaction").await, 0);
    }

    /// When another call stored the record first, a contract payment returns
    /// the sequence and the bytes of the stored envelope, not of its own.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn a_contract_preparation_returns_the_stored_winner() {
        let sandbox = StateSandbox::new().unwrap();
        let _home = StellarAgentHomeGuard::new(sandbox.path());
        let (payer, rpc) = contract_endpoint().await;
        let contract = format!("{}", stellar_strkey::Contract([2; 32]));
        let pay = Transfer {
            destination: &contract,
            amount: StellarAmount::from_stroops(10),
            asset: &Asset::Native,
            memo: &Memo::None,
            policy: None,
        };
        let later = |own: &str| {
            let Ok(TransactionEnvelope::Tx(mut envelope)) =
                TransactionEnvelope::from_xdr_base64(own, Limits::none())
            else {
                panic!("a V1 envelope");
            };
            assert_eq!(envelope.tx.seq_num.0, 42, "the payer's next sequence");
            envelope.tx.seq_num.0 = 47;
            TransactionEnvelope::Tx(envelope)
                .to_xdr_base64(Limits::none())
                .unwrap()
        };
        let (own, simulation) = prepare(payer.source(), &rpc, pay, |own| Some(later(own)))
            .await
            .unwrap();
        assert_eq!(simulation.facts.source_sequence, 46);
        let returned = simulation.sac_payment.unwrap();
        assert_eq!(returned.envelope_xdr, later(&own));
        assert_eq!(returned.payment.transaction().seq_num.0, 47);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn no_hook_skips_catchup() {
        let mock_server = wiremock::MockServer::start().await;
        mount_account_at_sequence(&mock_server, TEST_ADDRESS, 41, u64::MAX).await;
        let client = StellarRpcClient::new(&mock_server.uri()).expect("valid mock URL");

        let account = fetch_account_with_sequence_catchup(None, &client, TEST_ADDRESS, &[])
            .await
            .expect("fetch must succeed");

        assert_eq!(account.sequence_number, 41);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn no_floor_recorded_skips_catchup() {
        let mock_server = wiremock::MockServer::start().await;
        mount_account_at_sequence(&mock_server, TEST_ADDRESS, 41, u64::MAX).await;
        let client = StellarRpcClient::new(&mock_server.uri()).expect("valid mock URL");
        let hook = FakeHook::new();

        let account = fetch_account_with_sequence_catchup(Some(&hook), &client, TEST_ADDRESS, &[])
            .await
            .expect("fetch must succeed");

        assert_eq!(account.sequence_number, 41);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn sequence_at_or_above_floor_returns_immediately() {
        let mock_server = wiremock::MockServer::start().await;
        mount_account_at_sequence(&mock_server, TEST_ADDRESS, 50, u64::MAX).await;
        let client = StellarRpcClient::new(&mock_server.uri()).expect("valid mock URL");
        let hook = FakeHook::with_floor(TEST_ADDRESS, 50);

        let account = fetch_account_with_sequence_catchup(Some(&hook), &client, TEST_ADDRESS, &[])
            .await
            .expect("fetch must succeed");

        assert_eq!(account.sequence_number, 50);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn catches_up_within_the_bounded_window() {
        let mock_server = wiremock::MockServer::start().await;
        mount_account_at_sequence(&mock_server, TEST_ADDRESS, 40, 1).await;
        let client = StellarRpcClient::new(&mock_server.uri()).expect("valid mock URL");
        let hook = FakeHook::with_floor(TEST_ADDRESS, 50);

        mount_account_at_sequence(&mock_server, TEST_ADDRESS, 50, u64::MAX).await;

        let account = fetch_account_with_sequence_catchup_using(
            Some(&hook),
            &client,
            TEST_ADDRESS,
            &[],
            CATCHUP_MAX_POLLS,
            Duration::from_millis(1),
        )
        .await
        .expect("fetch must succeed");

        assert_eq!(
            account.sequence_number, 50,
            "must return the caught-up sequence, not the initial stale one"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn proceeds_with_stale_value_after_window_exhausted() {
        let mock_server = wiremock::MockServer::start().await;
        mount_account_at_sequence(&mock_server, TEST_ADDRESS, 40, u64::MAX).await;
        let client = StellarRpcClient::new(&mock_server.uri()).expect("valid mock URL");
        let hook = FakeHook::with_floor(TEST_ADDRESS, 50);

        let account = fetch_account_with_sequence_catchup_using(
            Some(&hook),
            &client,
            TEST_ADDRESS,
            &[],
            CATCHUP_MAX_POLLS,
            Duration::from_millis(1),
        )
        .await
        .expect("fetch must succeed even though it never catches up");

        assert_eq!(
            account.sequence_number, 40,
            "must proceed with the fetched (stale) value rather than block indefinitely or invent a sequence"
        );
        assert_eq!(
            mock_server.received_requests().await.unwrap().len(),
            1 + usize::try_from(CATCHUP_MAX_POLLS).unwrap(),
            "must perform initial fetch plus CATCHUP_MAX_POLLS catch-up polls before returning stale value"
        );
    }

    /// Under a deadline, the catch-up window ends at the deadline as it ends
    /// after the last poll: no poll that would start at or after the
    /// deadline is made, and the stale value is returned.
    #[tokio::test(flavor = "current_thread")]
    async fn the_catchup_window_ends_at_the_deadline() {
        let mock_server = wiremock::MockServer::start().await;
        mount_account_at_sequence(&mock_server, TEST_ADDRESS, 40, u64::MAX).await;
        let client = StellarRpcClient::new(&mock_server.uri()).expect("valid mock URL");
        let hook = FakeHook::with_floor(TEST_ADDRESS, 50);
        let poll_interval = Duration::from_millis(400);

        let started = std::time::Instant::now();
        let account = catch_up(
            Some(&hook),
            &client,
            TEST_ADDRESS,
            &[],
            CATCHUP_MAX_POLLS,
            poll_interval,
            Some(Instant::now() + Duration::from_millis(1_000)),
        )
        .await
        .expect("a window cut at the deadline returns the last-fetched value");

        assert_eq!(account.sequence_number, 40);
        assert!(
            started.elapsed() < Duration::from_millis(1_000),
            "no poll starts at or after the deadline: {:?}",
            started.elapsed()
        );
        let requests = mock_server.received_requests().await.unwrap().len();
        assert_eq!(requests, 3, "the first read and two polls fit the window");
    }

    /// Under a deadline, an account read still running at the deadline
    /// refuses with `network.endpoint_not_ready`.
    #[tokio::test(flavor = "current_thread")]
    async fn an_account_read_past_the_deadline_refuses() {
        use stellar_agent_test_support::EchoIdResponder;
        use wiremock::Mock;
        use wiremock::matchers::method;

        let mock_server = wiremock::MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(DelayedAnswer(
                EchoIdResponder::new(serde_json::json!({"entries": [], "latestLedger": 100})),
                Duration::from_secs(3),
            ))
            .mount(&mock_server)
            .await;
        let client = StellarRpcClient::new(&mock_server.uri()).expect("valid mock URL");

        let error = fetch_account_with_sequence_catchup_within(
            None,
            &client,
            TEST_ADDRESS,
            &[],
            Instant::now() + Duration::from_millis(300),
        )
        .await
        .expect_err("a read past the deadline refuses");

        assert_eq!(error.code(), "network.endpoint_not_ready", "{error:?}");
    }

    /// Answers as the inner responder does, after a delay.
    struct DelayedAnswer(stellar_agent_test_support::EchoIdResponder, Duration);

    impl wiremock::Respond for DelayedAnswer {
        fn respond(&self, request: &wiremock::Request) -> wiremock::ResponseTemplate {
            self.0.respond(request).set_delay(self.1)
        }
    }
}
