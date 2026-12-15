//! Manually run live testnet library payment test.
//!
//! Gated with `#[ignore]`. Run manually with:
//!
//! ```text
//! cargo test -p stellar-agent-network --test network pay_live:: -- --ignored
//! ```
//!
//! # Prerequisites
//!
//! Set the following environment variables before running:
//!
//! - `STELLAR_AGENT_TEST_SECRET_ENV`: the name of an env var holding the
//!   S-strkey for the source account (e.g. `SOURCE_SECRET`).
//! - `SOURCE_SECRET` (or whatever `STELLAR_AGENT_TEST_SECRET_ENV` names):
//!   the S-strkey for a funded testnet source account.
//! - `STELLAR_AGENT_TEST_SOURCE`: the G-strkey of the source account.
//! - `STELLAR_AGENT_TEST_DEST`: the G-strkey of the destination account.
//!
//! Both accounts must exist on testnet. The source must have at least 1.01 XLM
//! (to cover the payment + reserve + fee).
//!
//! # What it verifies
//!
//! The test builds and signs a 1,000-stroop native payment through library
//! APIs, submits it, and checks a 64-character hash and positive ledger.
//! `live_payment_uses_the_next_sequence_number` checks the same construction
//! offline and runs with the ordinary suite.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stdout,
    reason = "live test; panics, unwraps, and println are acceptable in manually-run integration tests"
)]

use std::time::Duration;
use zeroize::Zeroizing;

use stellar_agent_core::StellarAmount;
use stellar_agent_network::builder::{Asset, ClassicOpBuilder};
use stellar_agent_network::signing::software::SoftwareSigningKey;
use stellar_agent_network::{StellarRpcClient, fetch_account, submit_transaction_and_wait};

const TESTNET_RPC_URL: &str = "https://soroban-testnet.stellar.org";
const TESTNET_PASSPHRASE: &str = "Test SDF Network ; September 2015";

/// The live test's native payment amount: 0.0001 XLM.
const PAYMENT_STROOPS: i64 = 1_000;

/// Builds the live test's payment from the source account's current
/// sequence number. `ClassicOpBuilder` adds one, so the transaction takes
/// the next sequence number.
fn live_payment(source: &str, current_sequence: i64, destination: &str) -> ClassicOpBuilder {
    let mut builder = ClassicOpBuilder::new(source, current_sequence, TESTNET_PASSPHRASE, 100);
    builder
        .payment(
            destination,
            StellarAmount::from_stroops(PAYMENT_STROOPS),
            &Asset::Native,
        )
        .expect("payment op");
    builder
}

/// The live payment consumes the sequence number after the fetched one and
/// carries the intended payment.
#[test]
fn live_payment_uses_the_next_sequence_number() {
    use stellar_xdr::{
        Limits, MuxedAccount, OperationBody, PaymentOp, ReadXdr, TransactionEnvelope, Uint256,
    };

    const SOURCE: &str = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";
    const DESTINATION: &str = "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL";

    let xdr = live_payment(SOURCE, 100, DESTINATION)
        .build()
        .expect("build must succeed");
    let TransactionEnvelope::Tx(envelope) =
        TransactionEnvelope::from_xdr_base64(&xdr, Limits::none()).expect("valid envelope")
    else {
        panic!("expected a V1 envelope");
    };
    let tx = envelope.tx;
    assert_eq!(tx.seq_num.0, 101);
    let [operation] = tx.operations.as_slice() else {
        panic!("expected one operation: {:?}", tx.operations);
    };
    let destination = stellar_strkey::ed25519::PublicKey::from_string(DESTINATION).unwrap();
    assert_eq!(
        operation.body,
        OperationBody::Payment(PaymentOp {
            destination: MuxedAccount::Ed25519(Uint256(destination.0)),
            asset: stellar_xdr::Asset::Native,
            amount: PAYMENT_STROOPS,
        })
    );
}

/// Live testnet payment round-trip.
///
/// Requires funded accounts set via environment variables (see module doc).
/// Verifies that the transaction is submitted and confirmed on testnet.
#[tokio::test]
#[ignore = "requires funded testnet accounts and env vars; run manually"]
async fn live_payment_round_trip() {
    let source_gstrkey = std::env::var("STELLAR_AGENT_TEST_SOURCE")
        .expect("STELLAR_AGENT_TEST_SOURCE env var must be set");
    let dest_gstrkey = std::env::var("STELLAR_AGENT_TEST_DEST")
        .expect("STELLAR_AGENT_TEST_DEST env var must be set");
    let secret_var = std::env::var("STELLAR_AGENT_TEST_SECRET_ENV")
        .expect("STELLAR_AGENT_TEST_SECRET_ENV env var must be set");
    let s_strkey: Zeroizing<String> = Zeroizing::new(
        std::env::var(&secret_var).unwrap_or_else(|_| panic!("{secret_var} env var must be set")),
    );

    let mut private_key =
        stellar_strkey::ed25519::PrivateKey::from_string(&s_strkey).expect("valid S-strkey");
    let seed: Zeroizing<[u8; 32]> = Zeroizing::new(private_key.0);
    zeroize::Zeroize::zeroize(&mut private_key.0);
    drop(s_strkey); // Release the heap String holding the S-strkey.
    let signer = SoftwareSigningKey::new_from_zeroizing(seed);

    // Fetch source account to get sequence number.
    let client = StellarRpcClient::new(TESTNET_RPC_URL).expect("valid URL");
    let account = fetch_account(&client, &source_gstrkey, &[])
        .await
        .expect("source account must exist on testnet");

    let signed_xdr = live_payment(&source_gstrkey, account.sequence_number, &dest_gstrkey)
        .build_and_sign(&signer)
        .await
        .expect("sign must succeed");

    let result = submit_transaction_and_wait(
        &client,
        &signed_xdr,
        Duration::from_secs(60),
        TESTNET_PASSPHRASE,
        None,
        None,
    )
    .await
    .expect("transaction must confirm");

    println!(
        "live_payment_round_trip: confirmed in ledger {} tx_hash {}",
        result.ledger, result.tx_hash
    );
    assert_eq!(result.tx_hash.len(), 64, "tx_hash must be 64-char hex");
    assert!(result.ledger > 0, "ledger must be non-zero");
}
