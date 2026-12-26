//! Ledger signing over USB; the secret key never leaves the device.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use stellar_agent_core::error::{
    AuthError, InternalError, ProtocolError, WalletError, WalletStateError,
};
use stellar_ledger::hd_path::HdPath;
use stellar_ledger::{Blob, Exchange, LedgerSigner};
use tokio::runtime::Handle;
use tokio::time::timeout;
use tracing::warn;

use crate::blocking_task::run_blocking;
use crate::signing::{
    MessagePayload, Signer, SmartAccountAuthDigest, SorobanAuthPayload, TxSigningPayload,
    WebAuthnAssertion,
};

/// Hides the transport type of `LedgerSigner<T>`, so that `HardwareSigningKey` is not generic.
#[async_trait]
trait SignerDevice: Send + Sync {
    async fn device_sign_blob(
        &self,
        hd_path: HdPath,
        blob: [u8; 32],
    ) -> Result<Vec<u8>, stellar_ledger::Error>;

    /// Returns raw bytes because `stellar-ledger` bundles another version of
    /// `stellar-strkey`, whose key type differs from the workspace type.
    async fn device_public_key_bytes(
        &self,
        hd_path: HdPath,
    ) -> Result<[u8; 32], stellar_ledger::Error>;
}

#[async_trait]
impl<T> SignerDevice for LedgerSigner<T>
where
    T: Exchange + Send + Sync,
{
    async fn device_sign_blob(
        &self,
        hd_path: HdPath,
        blob: [u8; 32],
    ) -> Result<Vec<u8>, stellar_ledger::Error> {
        self.sign_blob(&hd_path, &blob).await
    }

    async fn device_public_key_bytes(
        &self,
        hd_path: HdPath,
    ) -> Result<[u8; 32], stellar_ledger::Error> {
        let pk = self.get_public_key(&hd_path).await?;
        Ok(pk.0)
    }
}

/// Leaves the user time to review and confirm on the device.
const DEFAULT_HARDWARE_TIMEOUT: Duration = Duration::from_secs(60);

/// A connected Ledger device that signs with one account key.
///
/// The device receives a 32-byte hash through its blind-signing command, so its
/// screen cannot show what a payload does. The user has to enable blind signing in
/// the Stellar app.
///
/// A locked device, a failed connection, and an unknown device status all return
/// `HardwareNotFound`. The log names the cause.
///
/// `HardwareTimeout` ends the wait, not the request: the device can still show it, and its
/// thread runs until the device answers. A signature that arrives later is dropped. Nothing
/// guards a second request in the same process, so a caller ends its command after this
/// error.
///
/// The raw hash-signing primitive is private:
///
/// ```compile_fail,E0624
/// use stellar_agent_network::HardwareSigningKey;
/// async fn raw(key: &HardwareSigningKey) {
///     let _ = key.sign_hash(&[0; 32], "message").await;
/// }
/// ```
#[non_exhaustive]
pub struct HardwareSigningKey {
    device: Arc<dyn SignerDevice>,
    hd_path: HdPath,
    timeout_duration: Duration,
}

impl HardwareSigningKey {
    /// Opens the first connected Ledger device at `m/44'/148'/0'`.
    ///
    /// # Errors
    ///
    /// `HardwareNotFound` when no Ledger is connected or the system cannot list or open it.
    pub fn native() -> Result<Self, WalletError> {
        let signer = stellar_ledger::native().map_err(map_ledger_error)?;
        Ok(Self {
            device: Arc::new(signer),
            hd_path: HdPath(0),
            timeout_duration: DEFAULT_HARDWARE_TIMEOUT,
        })
    }

    /// Uses `transport` to reach the device at `m/44'/148'/0'`, mainly for tests.
    #[must_use]
    pub fn new<T>(transport: T) -> Self
    where
        T: Exchange + Send + Sync + 'static,
    {
        Self {
            device: Arc::new(LedgerSigner::new(transport)),
            hd_path: HdPath(0),
            timeout_duration: DEFAULT_HARDWARE_TIMEOUT,
        }
    }

    /// Selects the account key at `m/44'/148'/<index>'`.
    #[must_use]
    pub fn with_account_index(mut self, index: u32) -> Self {
        self.hd_path = HdPath(index);
        self
    }

    /// Sets how long the wait for one device request may take; the default is 60 seconds.
    ///
    /// [`HardwareSigningKey`] describes what happens to the request after that.
    #[must_use]
    pub fn with_timeout(mut self, duration: Duration) -> Self {
        self.timeout_duration = duration;
        self
    }
}

impl HardwareSigningKey {
    /// Runs one device request on the blocking pool and waits for it up to the timeout.
    ///
    /// The USB transport blocks its thread until the device answers, so a timeout on
    /// the same thread would never fire. `request` names the request in the log.
    async fn run_request<T, Request>(
        &self,
        request: &str,
        send: impl FnOnce(Arc<dyn SignerDevice>) -> Request + Send + 'static,
    ) -> Result<T, WalletError>
    where
        T: Send + 'static,
        Request: Future<Output = Result<T, stellar_ledger::Error>>,
    {
        let device = Arc::clone(&self.device);
        let runtime = Handle::current();
        timeout(
            self.timeout_duration,
            run_blocking("Ledger request", move || runtime.block_on(send(device))),
        )
        .await
        .map_err(|_elapsed| {
            warn!(
                "hardware {request} request timed out after {:?}",
                self.timeout_duration
            );
            WalletError::WalletState(WalletStateError::HardwareTimeout)
        })??
        .map_err(map_ledger_error)
    }

    /// Asks the device to sign any 32 bytes, without an authorization check.
    ///
    /// The device cannot tell a transaction from a message, because both arrive as
    /// a hash through one command. Only the typed payloads keep them apart, so this
    /// function is private. `domain` names the payload kind in the log and in errors.
    async fn sign_hash(
        &self,
        hash: &[u8; 32],
        domain: &'static str,
    ) -> Result<[u8; 64], WalletError> {
        let (hd_path, hash) = (self.hd_path, *hash);
        let result = self
            .run_request(domain, move |device| async move {
                device.device_sign_blob(hd_path, hash).await
            })
            .await?;

        result.try_into().map_err(|v: Vec<u8>| {
            WalletError::Internal(InternalError::UnexpectedState {
                detail: format!(
                    "Ledger returned {} bytes for {domain} signature; expected 64",
                    v.len()
                ),
            })
        })
    }
}

#[async_trait]
impl Signer for HardwareSigningKey {
    async fn sign_tx_payload(&self, payload: &TxSigningPayload) -> Result<[u8; 64], WalletError> {
        payload.check_authorization_interval()?;
        payload.check_authorized_signer(self).await?;
        // The key request above can take long, so the authorization may have expired.
        payload.check_authorization_interval()?;
        self.sign_hash(payload.as_bytes(), "transaction").await
    }

    async fn sign_auth_digest(
        &self,
        digest: &SmartAccountAuthDigest,
    ) -> Result<[u8; 64], WalletError> {
        self.sign_hash(digest.as_bytes(), "auth-digest").await
    }

    async fn sign_soroban_address_auth_payload(
        &self,
        payload: &SorobanAuthPayload,
    ) -> Result<[u8; 64], WalletError> {
        payload.check_authorization_interval()?;
        payload.check_authorized_signer(self).await?;
        // The key request above can take long, so the authorization may have expired.
        payload.check_authorization_interval()?;
        self.sign_hash(payload.as_bytes(), "soroban-auth-payload")
            .await
    }

    async fn sign_message(&self, payload: &MessagePayload) -> Result<[u8; 64], WalletError> {
        self.sign_hash(payload.as_bytes(), "message").await
    }

    async fn sign_webauthn_assertion(
        &self,
        _auth_digest: &SmartAccountAuthDigest,
        _credential_id: &[u8],
    ) -> Result<WebAuthnAssertion, WalletError> {
        Err(WalletError::Auth(AuthError::SignerKindMismatch {
            signer_kind: "hardware",
            requested_primitive: "sign_webauthn_assertion",
        }))
    }

    /// Reads the public key from the device without a prompt.
    ///
    /// The request leaves P2 at `0x00`, which asks the Stellar app not to display the key.
    async fn public_key(&self) -> Result<stellar_strkey::ed25519::PublicKey, WalletError> {
        let hd_path = self.hd_path;
        let bytes = self
            .run_request("public-key", move |device| async move {
                device.device_public_key_bytes(hd_path).await
            })
            .await?;
        Ok(stellar_strkey::ed25519::PublicKey(bytes))
    }
}

const MAX_DEVICE_DETAIL_LEN: usize = 32;

/// Bounds device text and strips control characters from it.
///
/// A hostile device could otherwise put line breaks or terminal escape sequences
/// into the log and into error messages.
fn sanitize_device_detail(detail: &str) -> String {
    detail
        .chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .take(MAX_DEVICE_DETAIL_LEN)
        .collect()
}

/// Maps a device error to the wallet error that tells the user what to do.
///
/// The match names every variant, so a new upstream variant fails to compile here.
/// The logged texts are status codes and system errors and hold no secret.
fn map_ledger_error(err: stellar_ledger::Error) -> WalletError {
    use stellar_ledger::Error as LE;
    match err {
        LE::TxRejectedByUser(_) => WalletError::Auth(AuthError::HardwareUserRefused),
        LE::StellarAppNotOpen(detail) => {
            WalletError::WalletState(WalletStateError::HardwareWrongApp {
                expected: "Stellar".to_owned(),
                got: sanitize_device_detail(&detail),
            })
        }
        LE::DeviceLocked(detail) => {
            // The error code does not separate a locked device from an absent one;
            // only this log line does.
            warn!(
                "Ledger device is locked: {}",
                sanitize_device_detail(&detail)
            );
            WalletError::WalletState(WalletStateError::HardwareNotFound)
        }
        LE::HidApiError(e) => {
            warn!("HID API error: {}", sanitize_device_detail(&e.to_string()));
            WalletError::WalletState(WalletStateError::HardwareNotFound)
        }
        LE::LedgerHidError(e) => {
            warn!(
                "Ledger HID transport error: {}",
                sanitize_device_detail(&e.to_string())
            );
            WalletError::WalletState(WalletStateError::HardwareNotFound)
        }
        LE::LedgerConnectionError(detail) => {
            warn!(
                "Ledger connection error: {}",
                sanitize_device_detail(&detail)
            );
            WalletError::WalletState(WalletStateError::HardwareNotFound)
        }
        LE::APDUExchangeError(detail) => {
            // Every status code without a variant of its own arrives here.
            warn!("APDU exchange error: {}", sanitize_device_detail(&detail));
            WalletError::WalletState(WalletStateError::HardwareNotFound)
        }
        LE::BlindSigningModeNotEnabled(_) => {
            WalletError::WalletState(WalletStateError::HardwareBlindSigningDisabled)
        }
        LE::XdrError(e) => WalletError::Protocol(ProtocolError::XdrCodecFailed {
            detail: e.to_string(),
        }),
        LE::DecodeError(e) => WalletError::Internal(InternalError::UnexpectedState {
            detail: format!("Ledger returned malformed strkey: {e}"),
        }),
        LE::Bip32PathError(detail) => WalletError::Internal(InternalError::UnexpectedState {
            detail: format!(
                "BIP-32 path encoding failed: {}",
                sanitize_device_detail(&detail)
            ),
        }),
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test-only code; panics, unwrap and expect are acceptable in unit tests"
)]
mod tests {
    use std::collections::VecDeque;
    use std::ops::Deref;
    use std::sync::{Arc, Mutex};

    use async_trait::async_trait;
    use ledger_apdu::{APDUAnswer, APDUCommand};
    use stellar_agent_core::error::{ErrorCategory, WalletStateError};
    use stellar_ledger::Exchange;

    use super::*;

    // ─────────────────────────────────────────────────────────────────────
    // MockExchange: pure-Rust Exchange impl backed by a VecDeque of answers
    // ─────────────────────────────────────────────────────────────────────

    /// A scripted `Exchange` implementation for unit-testing hardware signing
    /// paths without a real device, without `http-transport`, and without
    /// `httpmock`.
    ///
    /// Responses are enqueued as raw APDU data bytes.  Each call to `exchange`
    /// pops the front answer.  An empty queue causes the exchange to return an
    /// error (simulating a lost connection).
    ///
    /// # Retcodes
    ///
    /// The retcode is encoded as the final two bytes of the response in
    /// big-endian format, following the APDU convention.
    struct MockExchange {
        /// Queue of pre-scripted raw answer bytes (data + retcode).
        answers: Mutex<VecDeque<Vec<u8>>>,
        commands: Arc<Mutex<Vec<APDUCommand<Vec<u8>>>>>,
        /// Runs on every exchange, while the device answers.
        on_exchange: Option<Box<dyn Fn() + Send + Sync>>,
    }

    impl MockExchange {
        /// Creates a `MockExchange` with no queued answers.
        fn empty() -> Self {
            Self {
                answers: Mutex::new(VecDeque::new()),
                commands: Arc::new(Mutex::new(Vec::new())),
                on_exchange: None,
            }
        }

        /// Creates a `MockExchange` with a single success response carrying
        /// `data` as the payload and `0x9000` (OK) as the retcode.
        fn with_success(mut data: Vec<u8>) -> Self {
            // Append 0x90 0x00 (retcode OK) as per APDU wire format.
            data.push(0x90);
            data.push(0x00);
            let mock = Self::empty();
            #[allow(
                clippy::unwrap_used,
                reason = "test-only construction; lock cannot be poisoned here"
            )]
            mock.answers.lock().unwrap().push_back(data);
            mock
        }

        /// Creates a `MockExchange` that returns a specific APDU retcode
        /// with empty payload data.
        fn with_retcode(retcode: u16) -> Self {
            let hi = (retcode >> 8) as u8;
            let lo = (retcode & 0xFF) as u8;
            let mock = Self::empty();
            #[allow(
                clippy::unwrap_used,
                reason = "test-only construction; lock cannot be poisoned here"
            )]
            mock.answers.lock().unwrap().push_back(vec![hi, lo]);
            mock
        }
    }

    /// `OwnedBytes` is a simple newtype over `Vec<u8>` that implements
    /// `Deref<Target = [u8]>` so it can serve as `Exchange::AnswerType`.
    struct OwnedBytes(Vec<u8>);

    impl Deref for OwnedBytes {
        type Target = [u8];
        fn deref(&self) -> &[u8] {
            &self.0
        }
    }

    #[async_trait]
    impl Exchange for MockExchange {
        type Error = std::io::Error;
        type AnswerType = OwnedBytes;

        async fn exchange<I>(
            &self,
            command: &APDUCommand<I>,
        ) -> Result<APDUAnswer<Self::AnswerType>, Self::Error>
        where
            I: Deref<Target = [u8]> + Send + Sync,
        {
            self.commands.lock().unwrap().push(APDUCommand {
                cla: command.cla,
                ins: command.ins,
                p1: command.p1,
                p2: command.p2,
                data: command.data.to_vec(),
            });
            if let Some(hook) = &self.on_exchange {
                hook();
            }
            let mut queue = self
                .answers
                .lock()
                .map_err(|_| std::io::Error::other("mock lock poisoned"))?;
            match queue.pop_front() {
                Some(raw) => {
                    // `APDUAnswer::from_answer` takes any `B: Deref<Target=[u8]>`.
                    // We pass `OwnedBytes(raw)` directly so the returned type is
                    // `APDUAnswer<OwnedBytes>` matching `Self::AnswerType`.
                    APDUAnswer::from_answer(OwnedBytes(raw))
                        .map_err(|_| std::io::Error::other("invalid APDU answer"))
                }
                None => Err(std::io::Error::other("MockExchange: answer queue empty")),
            }
        }
    }

    // ─────────────────────────────────────────────────────────────────────
    // Helpers
    // ─────────────────────────────────────────────────────────────────────

    fn key_with_mock(mock: MockExchange) -> HardwareSigningKey {
        HardwareSigningKey::new(mock)
    }

    // ─────────────────────────────────────────────────────────────────────
    // sanitize_device_detail unit tests
    // ─────────────────────────────────────────────────────────────────────

    #[test]
    fn sanitize_empty_input_returns_empty() {
        assert_eq!(sanitize_device_detail(""), "");
    }

    #[test]
    fn sanitize_strips_ansi_escape_and_control_characters() {
        // ESC (0x1B), tab, newline, carriage return, DEL (0x7F), NUL all stripped.
        let crafted = "app\x1B[31mRED\x1B[0m\tfoo\nbar\r\x7F\0baz";
        assert_eq!(sanitize_device_detail(crafted), "app[31mRED[0mfoobarbaz");
    }

    #[test]
    fn sanitize_strips_non_ascii_unicode() {
        // Unicode look-alikes (fullwidth, combining marks) stripped; plain ASCII retained.
        let crafted = "abc\u{FF21}def\u{0301}ghi";
        assert_eq!(sanitize_device_detail(crafted), "abcdefghi");
    }

    #[test]
    fn sanitize_truncates_to_32_chars() {
        let long = "A".repeat(100);
        let out = sanitize_device_detail(&long);
        assert_eq!(out.len(), 32);
        assert!(out.chars().all(|c| c == 'A'));
    }

    #[test]
    fn sanitize_preserves_space_and_graphic() {
        let s = "error 0x6511 app not open";
        assert_eq!(sanitize_device_detail(s), s);
    }

    // ─────────────────────────────────────────────────────────────────────
    // Error-mapping unit tests (pure; no async, no device required)
    // ─────────────────────────────────────────────────────────────────────

    #[test]
    fn map_tx_rejected_by_user() {
        let err = stellar_ledger::Error::TxRejectedByUser("user pressed X".to_owned());
        let mapped = map_ledger_error(err);
        assert_eq!(mapped.code(), "auth.hardware_user_refused");
        assert_eq!(mapped.category(), ErrorCategory::Auth);
    }

    #[test]
    fn map_stellar_app_not_open() {
        let err = stellar_ledger::Error::StellarAppNotOpen("0x6511".to_owned());
        let mapped = map_ledger_error(err);
        assert_eq!(mapped.code(), "wallet_state.hardware_wrong_app");
        assert_eq!(mapped.category(), ErrorCategory::WalletState);
        // The WrongApp variant should name "Stellar" as the expected app.
        if let WalletError::WalletState(WalletStateError::HardwareWrongApp { expected, .. }) =
            &mapped
        {
            assert_eq!(expected, "Stellar");
        } else {
            panic!("expected HardwareWrongApp, got: {mapped:?}");
        }
    }

    #[test]
    fn map_device_locked() {
        let err = stellar_ledger::Error::DeviceLocked("0x5515".to_owned());
        let mapped = map_ledger_error(err);
        assert_eq!(mapped.code(), "wallet_state.hardware_not_found");
    }

    #[test]
    fn map_blind_signing_disabled() {
        let err = stellar_ledger::Error::BlindSigningModeNotEnabled("0x6C66".to_owned());
        let mapped = map_ledger_error(err);
        assert_eq!(
            mapped.code(),
            "wallet_state.hardware_blind_signing_disabled"
        );
        assert_eq!(mapped.category(), ErrorCategory::WalletState);
    }

    #[test]
    fn map_ledger_connection_error() {
        let err = stellar_ledger::Error::LedgerConnectionError("no device".to_owned());
        let mapped = map_ledger_error(err);
        assert_eq!(mapped.code(), "wallet_state.hardware_not_found");
    }

    #[test]
    fn map_apdu_exchange_error() {
        let err = stellar_ledger::Error::APDUExchangeError("0xFFFF".to_owned());
        let mapped = map_ledger_error(err);
        assert_eq!(mapped.code(), "wallet_state.hardware_not_found");
    }

    #[test]
    fn map_xdr_error() {
        let xdr_err = stellar_xdr::Error::Invalid;
        let err = stellar_ledger::Error::XdrError(xdr_err);
        let mapped = map_ledger_error(err);
        assert_eq!(mapped.code(), "protocol.xdr_codec_failed");
        assert_eq!(mapped.category(), ErrorCategory::Protocol);
    }

    #[test]
    fn map_bip32_path_error() {
        let err = stellar_ledger::Error::Bip32PathError("overflow".to_owned());
        let mapped = map_ledger_error(err);
        assert_eq!(mapped.code(), "internal.unexpected_state");
        assert_eq!(mapped.category(), ErrorCategory::Internal);
    }

    /// Verifies the BIP-32 path error variant routes to
    /// `Internal(UnexpectedState)`.
    ///
    /// `stellar_ledger::Error::DecodeError` wraps a type from the `stellar-strkey`
    /// bundled inside `stellar-ledger`, which is a different, binary-incompatible
    /// version than the workspace `stellar-strkey`, so `DecodeError` cannot be
    /// constructed directly from this crate.
    /// `Bip32PathError` shares the same taxonomy mapping
    /// (`Internal(UnexpectedState)`) and can be constructed here, so this test
    /// uses it to verify the `Internal` category path is reachable.
    #[test]
    fn bip32_path_error_routes_to_internal_unexpected_state() {
        let err = stellar_ledger::Error::Bip32PathError("test".to_owned());
        let mapped = map_ledger_error(err);
        assert_eq!(mapped.category(), ErrorCategory::Internal);
    }

    // ─────────────────────────────────────────────────────────────────────
    // Mock-Exchange async signing tests
    // ─────────────────────────────────────────────────────────────────────

    /// A successful sign returns a 64-byte signature.
    #[tokio::test]
    async fn mock_sign_happy_path() {
        let sig_bytes = vec![0xABu8; 64];
        let key = key_with_mock(MockExchange::with_success(sig_bytes));
        let payload = [0u8; 32];
        let sig = key
            .sign_tx_payload(&TxSigningPayload::from_bytes_for_test(payload))
            .await
            .unwrap();
        assert_eq!(sig, [0xABu8; 64]);
    }

    /// APDU retcode 0x6985: user rejected.
    #[tokio::test]
    async fn mock_user_refused() {
        let key = key_with_mock(MockExchange::with_retcode(0x6985));
        let payload = [0u8; 32];
        let err = key
            .sign_tx_payload(&TxSigningPayload::from_bytes_for_test(payload))
            .await
            .unwrap_err();
        assert_eq!(err.code(), "auth.hardware_user_refused");
    }

    /// APDU retcode 0x6511: Stellar app not open.
    #[tokio::test]
    async fn mock_stellar_app_not_open() {
        let key = key_with_mock(MockExchange::with_retcode(0x6511));
        let payload = [0u8; 32];
        let err = key
            .sign_tx_payload(&TxSigningPayload::from_bytes_for_test(payload))
            .await
            .unwrap_err();
        assert_eq!(err.code(), "wallet_state.hardware_wrong_app");
    }

    /// APDU retcode 0x6C66: blind signing disabled.
    #[tokio::test]
    async fn mock_blind_signing_disabled() {
        let key = key_with_mock(MockExchange::with_retcode(0x6C66));
        let payload = [0u8; 32];
        let err = key
            .sign_tx_payload(&TxSigningPayload::from_bytes_for_test(payload))
            .await
            .unwrap_err();
        assert_eq!(err.code(), "wallet_state.hardware_blind_signing_disabled");
    }

    /// APDU retcode 0x5515: device locked.
    #[tokio::test]
    async fn mock_device_locked() {
        let key = key_with_mock(MockExchange::with_retcode(0x5515));
        let payload = [0u8; 32];
        let err = key
            .sign_tx_payload(&TxSigningPayload::from_bytes_for_test(payload))
            .await
            .unwrap_err();
        assert_eq!(err.code(), "wallet_state.hardware_not_found");
    }

    /// Empty queue simulates a connection error.
    #[tokio::test]
    async fn mock_connection_error() {
        let key = key_with_mock(MockExchange::empty());
        let payload = [0u8; 32];
        let err = key
            .sign_tx_payload(&TxSigningPayload::from_bytes_for_test(payload))
            .await
            .unwrap_err();
        assert_eq!(err.code(), "wallet_state.hardware_not_found");
    }

    /// Unknown APDU retcode maps to `HardwareNotFound` via `APDUExchangeError`.
    #[tokio::test]
    async fn mock_unknown_apdu_retcode() {
        let key = key_with_mock(MockExchange::with_retcode(0xDEAD));
        let payload = [0u8; 32];
        let err = key
            .sign_tx_payload(&TxSigningPayload::from_bytes_for_test(payload))
            .await
            .unwrap_err();
        assert_eq!(err.code(), "wallet_state.hardware_not_found");
    }

    /// Request timeout of the timeout tests.
    const SHORT_TIMEOUT: Duration = Duration::from_millis(5);

    /// Ends a [`BlockingExchange`] that its test never releases, so a timeout
    /// that never fires fails the test instead of hanging it. No passing test
    /// waits this long.
    const HANG_LIMIT: Duration = Duration::from_secs(10);

    /// Test `Exchange` double that blocks its thread, as the read over USB
    /// does, until the test drops the sender of `release`.
    struct BlockingExchange {
        release: Mutex<std::sync::mpsc::Receiver<()>>,
    }

    /// A key whose device blocks until the returned sender drops. The caller
    /// holds the sender until its call has returned.
    fn key_with_blocked_device() -> (HardwareSigningKey, std::sync::mpsc::Sender<()>) {
        let (held, release) = std::sync::mpsc::channel();
        let device = BlockingExchange {
            release: Mutex::new(release),
        };
        let key = HardwareSigningKey::new(device).with_timeout(SHORT_TIMEOUT);
        (key, held)
    }

    #[async_trait]
    impl Exchange for BlockingExchange {
        type Error = std::io::Error;
        type AnswerType = OwnedBytes;

        async fn exchange<I>(
            &self,
            _command: &APDUCommand<I>,
        ) -> Result<APDUAnswer<Self::AnswerType>, Self::Error>
        where
            I: Deref<Target = [u8]> + Send + Sync,
        {
            let _ = self.release.lock().unwrap().recv_timeout(HANG_LIMIT);
            Err(std::io::Error::other(
                "the device answers after the timeout",
            ))
        }
    }

    /// Signing times out while the transport blocks its thread.
    #[tokio::test]
    async fn mock_timeout() {
        let (key, held) = key_with_blocked_device();

        let payload = [0u8; 32];
        let err = key
            .sign_tx_payload(&TxSigningPayload::from_bytes_for_test(payload))
            .await
            .unwrap_err();
        drop(held);
        assert_eq!(err.code(), "wallet_state.hardware_timeout");
    }

    /// Asserts that `HardwareSigningKey::sign_webauthn_assertion` returns
    /// `AuthError::SignerKindMismatch { signer_kind: "hardware", .. }`.
    ///
    /// The Ledger Stellar app does not support secp256r1 / passkey signing; the
    /// refusal must be immediate and require no device interaction (no mock
    /// APDU exchange is consumed).
    #[tokio::test]
    async fn hardware_signer_refuses_webauthn_assertion_with_kind_mismatch() {
        use stellar_agent_core::error::AuthError;

        // MockExchange::empty() queues no APDU responses; the refusal must
        // return before any device interaction occurs.
        let key = key_with_mock(MockExchange::empty());
        let auth_digest = [0xAB_u8; 32];
        let credential_id = b"test-credential-id";

        let err = key
            .sign_webauthn_assertion(
                &SmartAccountAuthDigest::from_bytes_for_test(auth_digest),
                credential_id,
            )
            .await
            .unwrap_err();

        assert_eq!(err.code(), "auth.signer_kind_mismatch");
        match err {
            WalletError::Auth(AuthError::SignerKindMismatch {
                signer_kind,
                requested_primitive,
            }) => {
                assert_eq!(signer_kind, "hardware");
                assert_eq!(requested_primitive, "sign_webauthn_assertion");
            }
            other => panic!("expected SignerKindMismatch, got: {other:?}"),
        }
    }

    // ─────────────────────────────────────────────────────────────────────
    // sign_auth_digest via mock
    // ─────────────────────────────────────────────────────────────────────

    /// `sign_auth_digest` succeeds and returns a 64-byte signature.
    #[tokio::test]
    async fn mock_sign_auth_digest_happy_path() {
        let sig_bytes = vec![0xCDu8; 64];
        let key = key_with_mock(MockExchange::with_success(sig_bytes));
        let digest = [0x01u8; 32];
        let sig = key
            .sign_auth_digest(&SmartAccountAuthDigest::from_bytes_for_test(digest))
            .await
            .unwrap();
        assert_eq!(sig, [0xCDu8; 64]);
    }

    /// `sign_auth_digest` propagates user-refused on retcode 0x6985.
    #[tokio::test]
    async fn mock_sign_auth_digest_user_refused() {
        let key = key_with_mock(MockExchange::with_retcode(0x6985));
        let digest = [0x02u8; 32];
        let err = key
            .sign_auth_digest(&SmartAccountAuthDigest::from_bytes_for_test(digest))
            .await
            .unwrap_err();
        assert_eq!(err.code(), "auth.hardware_user_refused");
    }

    /// `sign_auth_digest` times out while the transport blocks its thread.
    #[tokio::test]
    async fn mock_sign_auth_digest_timeout() {
        let (key, held) = key_with_blocked_device();
        let digest = [0x03u8; 32];
        let err = key
            .sign_auth_digest(&SmartAccountAuthDigest::from_bytes_for_test(digest))
            .await
            .unwrap_err();
        drop(held);
        assert_eq!(err.code(), "wallet_state.hardware_timeout");
    }

    // ─────────────────────────────────────────────────────────────────────
    // sign_soroban_address_auth_payload via mock
    // ─────────────────────────────────────────────────────────────────────

    /// `sign_soroban_address_auth_payload` succeeds and returns a 64-byte signature.
    #[tokio::test]
    async fn mock_sign_soroban_address_auth_payload_happy_path() {
        let sig_bytes = vec![0xEFu8; 64];
        let key = key_with_mock(MockExchange::with_success(sig_bytes));
        let payload = [0x04u8; 32];
        let sig = key
            .sign_soroban_address_auth_payload(&SorobanAuthPayload::from_bytes_for_test(payload))
            .await
            .unwrap();
        assert_eq!(sig, [0xEFu8; 64]);
    }

    #[tokio::test]
    async fn soroban_binding_refuses_another_key() {
        let own_key = [7; 32];
        let mock = MockExchange::with_success(own_key.to_vec());
        let commands = Arc::clone(&mock.commands);
        let key = key_with_mock(mock);
        let bytes = [0x3c; 32];
        let wrong = SorobanAuthPayload::bound_for_test(bytes, [0; 32]);
        let error = key
            .sign_soroban_address_auth_payload(&wrong)
            .await
            .unwrap_err();
        assert_eq!(error.code(), "network.protected_authorization_refused");
        assert!(
            commands
                .lock()
                .unwrap()
                .iter()
                .all(|command| command.ins != 0x08)
        );
        for (payload, answers) in [
            (
                SorobanAuthPayload::from_bytes_for_test(bytes),
                vec![vec![0x5a; 64]],
            ),
            (
                SorobanAuthPayload::bound_for_test(bytes, own_key),
                vec![own_key.to_vec(), vec![0x5a; 64]],
            ),
        ] {
            let mock = MockExchange::empty();
            for mut answer in answers {
                answer.extend_from_slice(&[0x90, 0x00]);
                mock.answers.lock().unwrap().push_back(answer);
            }
            let key = key_with_mock(mock);
            assert_eq!(
                key.sign_soroban_address_auth_payload(&payload)
                    .await
                    .unwrap(),
                [0x5a; 64]
            );
        }
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn transaction_binding_refuses_another_key() {
        let own_key = [7; 32];
        let mock = MockExchange::with_success(own_key.to_vec());
        let commands = Arc::clone(&mock.commands);
        let key = key_with_mock(mock);
        let bytes = [0x3c; 32];
        let wrong = TxSigningPayload::bound_for_test(bytes, [0; 32]);
        let error = key.sign_tx_payload(&wrong).await.unwrap_err();
        assert_eq!(error.code(), "network.protected_authorization_refused");
        assert!(
            commands
                .lock()
                .unwrap()
                .iter()
                .all(|command| command.ins != 0x08)
        );
        for (payload, answers) in [
            (
                TxSigningPayload::from_bytes_for_test(bytes),
                vec![vec![0x5a; 64]],
            ),
            (
                TxSigningPayload::bound_for_test(bytes, own_key),
                vec![own_key.to_vec(), vec![0x5a; 64]],
            ),
        ] {
            let mock = MockExchange::empty();
            for mut answer in answers {
                answer.extend_from_slice(&[0x90, 0x00]);
                mock.answers.lock().unwrap().push_back(answer);
            }
            let key = key_with_mock(mock);
            assert_eq!(key.sign_tx_payload(&payload).await.unwrap(), [0x5a; 64]);
        }
    }

    /// Both payload kinds check the interval before and after the key exchange.
    /// An invalid initial time sends no command; expiry during access sends no signature command.
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn transaction_signing_rechecks_the_authorization_after_the_key_exchange() {
        let own_key = [7; 32];
        let payload = TxSigningPayload::bound_between_for_test([0x3c; 32], own_key, 1_000, 2_000);
        let soroban = SorobanAuthPayload::bound_between_for_test([0x3c; 32], own_key, 1_000, 2_000);
        let clock = Arc::new(crate::clock::set_now_ms_for_test(1_500));
        for is_soroban in [false, true] {
            for (initial_ms, answered_at_ms, refusal) in [
                (999, 1_500, Some("not_yet_valid")),
                (2_000, 1_500, Some("expired")),
                (1_500, 999, Some("not_yet_valid")),
                (1_500, 2_000, Some("expired")),
                (1_500, 1_999, None),
            ] {
                clock.set(initial_ms);
                let mut mock = MockExchange::empty();
                for mut answer in [own_key.to_vec(), vec![0x5a; 64]] {
                    answer.extend_from_slice(&[0x90, 0x00]);
                    mock.answers.lock().unwrap().push_back(answer);
                }
                let device_clock = Arc::clone(&clock);
                mock.on_exchange = Some(Box::new(move || device_clock.set(answered_at_ms)));
                let commands = Arc::clone(&mock.commands);
                let key = key_with_mock(mock);
                let (warnings, _guard) = stellar_agent_test_support::WarningCapture::capture(Some(
                    "stellar_agent_network",
                ));
                let result = if is_soroban {
                    key.sign_soroban_address_auth_payload(&soroban).await
                } else {
                    key.sign_tx_payload(&payload).await
                };
                if initial_ms != 1_500 {
                    assert!(commands.lock().unwrap().is_empty());
                }
                let sign_commands = commands
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|command| command.ins == 0x08)
                    .count();
                if let Some(label) = refusal {
                    assert_eq!(
                        result.err().map(|error| error.code()),
                        Some("network.protected_authorization_refused"),
                        "answered at {answered_at_ms}"
                    );
                    assert_eq!(
                        crate::signing::test_doubles::refused_preconditions(&warnings),
                        [label]
                    );
                    assert_eq!(sign_commands, 0, "answered at {answered_at_ms}");
                } else {
                    assert_eq!(result.unwrap(), [0x5a; 64]);
                    assert_eq!(sign_commands, 1);
                }
            }
        }
    }

    /// `sign_message` goes through the device's hash-signing command and
    /// returns its 64-byte signature; a short response is refused as for the
    /// other domains.
    #[tokio::test]
    async fn mock_sign_message_signs_through_the_hash_command() {
        let mock = MockExchange::with_success(vec![0x5Au8; 64]);
        let commands = Arc::clone(&mock.commands);
        let key = key_with_mock(mock);
        let sig = key
            .sign_message(&MessagePayload::sep53(b"hardware message"))
            .await
            .unwrap();
        assert_eq!(sig, [0x5Au8; 64]);
        {
            use sha2::{Digest as _, Sha256};

            let commands = commands.lock().unwrap();
            assert_eq!(commands.len(), 1);
            let command = &commands[0];
            assert_eq!(command.ins, 0x08);
            let expected_digest = Sha256::digest(b"Stellar Signed Message:\nhardware message");
            let mut expected_data = vec![3];
            expected_data.extend_from_slice(&0x8000_002cu32.to_be_bytes());
            expected_data.extend_from_slice(&0x8000_0094u32.to_be_bytes());
            expected_data.extend_from_slice(&0x8000_0000u32.to_be_bytes());
            expected_data.extend_from_slice(&expected_digest);
            assert_eq!(command.data, expected_data);
        }

        let key = key_with_mock(MockExchange::with_success(vec![0x5Au8; 12]));
        let err = key
            .sign_message(&MessagePayload::sep53(b"hardware message"))
            .await
            .unwrap_err();
        assert_eq!(err.code(), "internal.unexpected_state");
        assert!(err.message().contains("12"), "{}", err.message());
    }

    /// `sign_soroban_address_auth_payload` propagates blind-signing-disabled on retcode 0x6C66.
    #[tokio::test]
    async fn mock_sign_soroban_address_auth_payload_blind_signing_disabled() {
        let key = key_with_mock(MockExchange::with_retcode(0x6C66));
        let payload = [0x05u8; 32];
        let err = key
            .sign_soroban_address_auth_payload(&SorobanAuthPayload::from_bytes_for_test(payload))
            .await
            .unwrap_err();
        assert_eq!(err.code(), "wallet_state.hardware_blind_signing_disabled");
    }

    /// `sign_soroban_address_auth_payload` times out while the transport
    /// blocks its thread.
    #[tokio::test]
    async fn mock_sign_soroban_address_auth_payload_timeout() {
        let (key, held) = key_with_blocked_device();
        let payload = [0x06u8; 32];
        let err = key
            .sign_soroban_address_auth_payload(&SorobanAuthPayload::from_bytes_for_test(payload))
            .await
            .unwrap_err();
        drop(held);
        assert_eq!(err.code(), "wallet_state.hardware_timeout");
    }

    // ─────────────────────────────────────────────────────────────────────
    // public_key() via mock
    // ─────────────────────────────────────────────────────────────────────

    /// `public_key()` returns a 32-byte public key matching the seed that the
    /// mock APDU response encodes.  The mock returns 32 raw bytes + 0x9000.
    /// The `stellar_ledger::LedgerSigner::get_public_key` call wraps those
    /// 32 bytes in a strkey and returns it; the bridge extracts `.0`.
    /// We use a well-known ed25519 seed to produce a deterministic 32-byte
    /// public key and verify the round-trip.
    #[tokio::test]
    async fn mock_public_key_happy_path() {
        use ed25519_dalek::SigningKey;

        let seed = [0x77u8; 32];
        let expected_pk_bytes = SigningKey::from_bytes(&seed).verifying_key().to_bytes();

        // stellar-ledger encodes the public key as a raw 32-byte payload in
        // the APDU response data (before the 0x9000 retcode suffix).
        // `get_public_key` returns stellar_ledger::stellar_strkey::ed25519::PublicKey(bytes).
        // The bridge extracts `.0`, which is the 32-byte array.
        let key = key_with_mock(MockExchange::with_success(expected_pk_bytes.to_vec()));
        let pk = key.public_key().await.unwrap();
        assert_eq!(
            pk.0, expected_pk_bytes,
            "public key byte bridge must return the 32 bytes from the APDU response"
        );
    }

    /// `public_key()` times out while the transport blocks its thread.
    #[tokio::test]
    async fn mock_public_key_timeout() {
        let (key, held) = key_with_blocked_device();
        let err = key.public_key().await.unwrap_err();
        drop(held);
        assert_eq!(err.code(), "wallet_state.hardware_timeout");
    }

    /// `public_key()` propagates device errors; here an empty queue simulates a
    /// transport failure, which routes to `HardwareNotFound`.
    #[tokio::test]
    async fn mock_public_key_device_error() {
        let key = key_with_mock(MockExchange::empty());
        let err = key.public_key().await.unwrap_err();
        assert_eq!(err.code(), "wallet_state.hardware_not_found");
    }

    // ─────────────────────────────────────────────────────────────────────
    // Short-signature error path
    // ─────────────────────────────────────────────────────────────────────

    /// When `stellar-ledger` returns fewer than 64 bytes for a signing
    /// response, `sign_tx_payload` must return
    /// `Internal(UnexpectedState)` describing the byte count.
    ///
    /// The mock returns 32 bytes of signature data + 0x9000.  The
    /// `Vec<u8>::try_into::<[u8; 64]>()` call inside the signing path
    /// fails because the vector is 32 bytes, triggering the error arm.
    #[tokio::test]
    async fn sign_tx_payload_short_signature_returns_unexpected_state() {
        // 32 bytes of payload data (not 64), so the try_into conversion fails.
        let short_sig = vec![0xFFu8; 32];
        let key = key_with_mock(MockExchange::with_success(short_sig));
        let payload = [0u8; 32];
        let err = key
            .sign_tx_payload(&TxSigningPayload::from_bytes_for_test(payload))
            .await
            .unwrap_err();
        assert_eq!(err.code(), "internal.unexpected_state");
        assert_eq!(err.category(), ErrorCategory::Internal);
        // The error message must name the actual byte count.
        assert!(
            err.message().contains("32"),
            "error message must include the byte count; got: {}",
            err.message()
        );
    }

    /// Same short-signature invariant for `sign_auth_digest`.
    #[tokio::test]
    async fn sign_auth_digest_short_signature_returns_unexpected_state() {
        let short_sig = vec![0xFFu8; 16];
        let key = key_with_mock(MockExchange::with_success(short_sig));
        let digest = [0u8; 32];
        let err = key
            .sign_auth_digest(&SmartAccountAuthDigest::from_bytes_for_test(digest))
            .await
            .unwrap_err();
        assert_eq!(err.code(), "internal.unexpected_state");
        assert!(
            err.message().contains("16"),
            "error message must include the byte count; got: {}",
            err.message()
        );
    }

    /// Same short-signature invariant for `sign_soroban_address_auth_payload`.
    #[tokio::test]
    async fn sign_soroban_auth_payload_short_signature_returns_unexpected_state() {
        let short_sig = vec![0xFFu8; 8];
        let key = key_with_mock(MockExchange::with_success(short_sig));
        let payload = [0u8; 32];
        let err = key
            .sign_soroban_address_auth_payload(&SorobanAuthPayload::from_bytes_for_test(payload))
            .await
            .unwrap_err();
        assert_eq!(err.code(), "internal.unexpected_state");
        assert!(
            err.message().contains("8"),
            "error message must include the byte count; got: {}",
            err.message()
        );
    }

    // ─────────────────────────────────────────────────────────────────────
    // Builder method assertions
    // ─────────────────────────────────────────────────────────────────────

    /// `with_account_index` sets the HD path used for subsequent signing.
    ///
    /// Constructs a key with a non-zero account index and signs against a mock
    /// that returns a fixed 64-byte signature, verifying that the builder
    /// accepts the index without panicking or erroring.
    #[tokio::test]
    async fn with_account_index_is_accepted_by_builder() {
        let sig_bytes = vec![0x12u8; 64];
        let mock = MockExchange::with_success(sig_bytes);
        let commands = Arc::clone(&mock.commands);
        let key = key_with_mock(mock).with_account_index(3);
        let payload = [0u8; 32];
        let sig = key
            .sign_tx_payload(&TxSigningPayload::from_bytes_for_test(payload))
            .await
            .unwrap();
        assert_eq!(sig, [0x12u8; 64]);
        let commands = commands.lock().unwrap();
        assert_eq!(commands.len(), 1);
        assert_eq!(commands[0].ins, 0x08);
        let mut expected_data = vec![3];
        expected_data.extend_from_slice(&0x8000_002cu32.to_be_bytes());
        expected_data.extend_from_slice(&0x8000_0094u32.to_be_bytes());
        expected_data.extend_from_slice(&0x8000_0003u32.to_be_bytes());
        expected_data.extend_from_slice(&payload);
        assert_eq!(commands[0].data, expected_data);
    }

    /// `DEFAULT_HARDWARE_TIMEOUT` is 60 seconds as documented.
    #[test]
    fn default_hardware_timeout_is_60_seconds() {
        assert_eq!(DEFAULT_HARDWARE_TIMEOUT.as_secs(), 60);
    }

    // ─────────────────────────────────────────────────────────────────────
    // map_ledger_error: APDUExchangeError
    // ─────────────────────────────────────────────────────────────────────

    /// `APDUExchangeError` (the catch-all for unexpected APDU retcodes) maps to
    /// `HardwareNotFound` with category `WalletState`.
    ///
    /// `HidApiError` and `LedgerHidError` also map to `HardwareNotFound` in their
    /// own arms. No test constructs them: `hidapi::HidError` and
    /// `ledger_transport_hid::LedgerHIDError` are not exported by `stellar-ledger`.
    #[test]
    fn map_apdu_exchange_error_category_is_wallet_state() {
        let err = stellar_ledger::Error::APDUExchangeError("0x6D00".to_owned());
        let mapped = map_ledger_error(err);
        assert_eq!(mapped.code(), "wallet_state.hardware_not_found");
        assert_eq!(mapped.category(), ErrorCategory::WalletState);
    }

    // ─────────────────────────────────────────────────────────────────────
    // Real-device integration tests (ignored; require hardware)
    // ─────────────────────────────────────────────────────────────────────

    #[tokio::test]
    #[ignore = "requires connected Ledger with Stellar app open"]
    async fn real_device_sign_roundtrip() {
        // Signs a known payload on a real connected Ledger device and verifies
        // the result with ed25519.
        //
        // To run: cargo test -p stellar-agent-network real_device_sign_roundtrip -- --ignored
        //
        // Device requirements:
        //   1. Stellar app open.
        //   2. "Allow blind signing" enabled in Stellar app settings.
        use ed25519_dalek::{Signature, Verifier, VerifyingKey};

        let key = HardwareSigningKey::native().expect("Ledger must be connected");
        let payload = [0xAB_u8; 32];
        let sig_bytes = key
            .sign_tx_payload(&TxSigningPayload::from_bytes_for_test(payload))
            .await
            .expect("signing must succeed");
        let pk = key
            .public_key()
            .await
            .expect("public key fetch must succeed");
        let vk = VerifyingKey::from_bytes(&pk.0).expect("public key must be valid ed25519");
        let sig = Signature::from_bytes(&sig_bytes);
        vk.verify(&payload, &sig)
            .expect("signature produced by Ledger must verify");
    }

    #[tokio::test]
    #[ignore = "requires connected Ledger with Stellar app open"]
    async fn real_device_public_key_is_valid_strkey() {
        // Public key fetched from device must encode to a valid G-strkey.
        let key = HardwareSigningKey::native().expect("Ledger must be connected");
        let pk = key
            .public_key()
            .await
            .expect("public key fetch must succeed");
        let strkey = pk.to_string();
        assert!(
            strkey.starts_with('G'),
            "public key must encode to a G-strkey, got: {strkey}"
        );
    }
}
