//! Real submission records in isolated temporary state.
#![allow(
    clippy::unwrap_used,
    reason = "test and benchmark fixture construction"
)]
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use stellar_agent_core::audit_log::writer::AuditWriter;
use stellar_agent_core::error::{SignedRequest, SubmissionError, WalletError};
use stellar_agent_core::profile::{receipt::ReceiptStore, schema::Profile};
use stellar_agent_network::{WalletSubmissionRecorder, policy_state::PersistedWindowStore};
use stellar_agent_pool::PoolError;
use stellar_agent_test_support::timing::HANG_LIMIT;

pub struct RecorderFixture {
    pub dir: tempfile::TempDir,
    pub profile: Profile,
    pub receipts: ReceiptStore,
    pub legs: Vec<stellar_agent_core::audit_log::schema::ValueLegRecord>,
    audit: Arc<Mutex<AuditWriter>>,
}

/// Installs the in-memory keyring once per test binary.
///
/// The window store keeps its key and generation in the keyring. One store for
/// every test of the binary means a test running in parallel never finds the
/// store replaced under it.
pub fn install_keyring() {
    static KEYRING: std::sync::Once = std::sync::Once::new();
    KEYRING.call_once(|| stellar_agent_test_support::keyring_mock::install().unwrap());
}

impl RecorderFixture {
    #[allow(
        dead_code,
        clippy::panic,
        reason = "only the init and submit tests exercise timeouts"
    )]
    pub fn assert_timeout<T>(
        &self,
        result: Result<T, PoolError>,
        expected_seconds: u64,
    ) -> stellar_agent_core::profile::receipt::SubmissionReceipt {
        let Err(PoolError::Wallet(error)) = result else {
            panic!("expected a wallet timeout")
        };
        let [receipt] = <[_; 1]>::try_from(self.receipts.all().unwrap()).unwrap();
        assert!(
            matches!(
                error.inner(),
                WalletError::Submission(SubmissionError::TxTimeout { tx_hash, seconds })
                    if tx_hash == &receipt.tx_hash && *seconds == expected_seconds
            ),
            "{error:?}"
        );
        assert_eq!(
            error.signed_request(),
            Some(&SignedRequest {
                ledger: None,
                tx_hash: None,
                envelope_hash: Some(receipt.envelope_hash.clone()),
            })
        );
        assert_eq!(
            receipt.status,
            stellar_agent_core::profile::receipt::ReceiptStatus::Pending
        );
        assert!(receipt.submitted);
        receipt
    }

    pub fn new() -> Self {
        install_keyring();
        let dir = tempfile::tempdir().unwrap();
        let mut profile = Profile::builder_testnet("pool-test", "source", "pool-test", "nonce")
            .audit_log_path(dir.path().join("audit.log"))
            .build();
        // Each fixture keeps its window key and generation apart, so fixtures
        // in parallel tests never share a generation.
        let window_key = profile.policy_window_state_key_id.clone();
        profile.policy_window_state_key_id =
            stellar_agent_core::profile::schema::KeyringEntryRef::new(
                window_key.service,
                format!(
                    "{}-{}",
                    window_key.account,
                    dir.path().file_name().unwrap().to_string_lossy()
                ),
            );
        let receipts = ReceiptStore::open_at(dir.path(), "pool-test").unwrap();
        let audit = Arc::new(Mutex::new(
            AuditWriter::open(profile.audit_log_path.clone(), None).unwrap(),
        ));
        Self {
            dir,
            profile,
            receipts,
            legs: Vec::new(),
            audit,
        }
    }

    pub fn recorder(&self) -> WalletSubmissionRecorder<'_> {
        WalletSubmissionRecorder::new(
            &self.profile,
            "pool-test",
            "pool submission",
            Some("stellar:testnet".to_owned()),
            stellar_agent_core::audit_log::PolicyDecision::Allow,
            self.legs.clone(),
            Vec::new(),
            self.receipts.clone(),
            PersistedWindowStore::at_path(self.dir.path().join("window")),
            Some(self.audit.clone()),
            None,
            "pool-test-request",
            stellar_agent_core::timefmt::now_unix_ms().unwrap(),
        )
    }
}

/// Polls `call` once and returns what that poll gave.
///
/// The poll runs on its own thread in the caller's runtime, so a poll that
/// blocks fails the test instead of hanging it.
#[allow(
    dead_code,
    clippy::expect_used,
    reason = "only the submit tests poll a call by hand"
)]
pub fn poll_once<T: Send + 'static>(call: impl Future<Output = T> + Send + 'static) -> Poll<T> {
    let runtime = tokio::runtime::Handle::current();
    let (answer, answered) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _runtime = runtime.enter();
        let poll = std::pin::pin!(call).poll(&mut Context::from_waker(Waker::noop()));
        let _ = answer.send(poll);
    });
    answered
        .recv_timeout(HANG_LIMIT)
        .expect("one poll ends without blocking its thread")
}

/// Reports whether the network refused a submission because of a stale
/// sequence number.
///
/// A transaction that fails on the ledger gives
/// [`SubmissionError::SequenceNumberStale`]. An endpoint that refuses the
/// transaction at `sendTransaction` gives [`SubmissionError::TxMalformed`],
/// whose detail holds the result name `TxBadSeq` only as text.
#[allow(
    dead_code,
    reason = "only the submit and testnet tests and the example classify failures"
)]
pub fn is_stale_sequence(error: &PoolError) -> bool {
    let PoolError::Wallet(error) = error else {
        return false;
    };
    match error.inner() {
        WalletError::Submission(SubmissionError::SequenceNumberStale) => true,
        WalletError::Submission(SubmissionError::TxMalformed { detail }) => {
            detail.contains("TxBadSeq")
        }
        _ => false,
    }
}

/// Advances only the confirmation deadline after a real loopback poll has begun.
/// A six-second I/O bound catches stalled mocks; the submission retains its
/// production 120-second deadline, inside a 360-second virtual outer bound.
#[allow(dead_code, reason = "shared by the initialization timeout pin")]
pub async fn expire_confirmation<F: std::future::Future>(
    future: F,
    server: &wiremock::MockServer,
) -> F::Output {
    tokio::time::timeout(std::time::Duration::from_secs(360), async {
        tokio::pin!(future);
        let observed_poll = tokio::time::timeout(std::time::Duration::from_secs(6), async {
            loop {
                if server.received_requests().await.unwrap().iter().any(|request| {
                    serde_json::from_slice::<serde_json::Value>(&request.body).unwrap()["method"] == "getTransaction"
                }) { break; }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        });
        tokio::select! {
            result = &mut future => result,
            result = observed_poll => {
                result.unwrap();
                tokio::time::pause();
                tokio::time::advance(std::time::Duration::from_secs(121)).await;
                tokio::time::resume();
                tokio::time::timeout(std::time::Duration::from_secs(6), future).await.unwrap()
            }
        }
    }).await.unwrap()
}
