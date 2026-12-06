use std::time::Duration;

use stellar_agent_core::error::WalletError;
use stellar_agent_network::mainnet::MainnetConsumer;
use stellar_agent_network::{
    ExposedIntent, Mainnet, MainnetSubmitGrant, RecorderSubmitGrant, SentByError,
    StellarRpcClient, SubmissionRecorder, SubmissionResult, SubmissionSignerKind, SubmitGrant,
    Testnet, submit_authorized_transaction_and_wait, submit_transaction_and_wait,
    submit_transaction_and_wait_sent_by,
};

fn testnet(grant: SubmitGrant<Testnet>) -> RecorderSubmitGrant {
    grant.into()
}

fn mainnet(grant: SubmitGrant<Mainnet>) -> MainnetSubmitGrant {
    grant
}

/// The public submit entries keep their parameters and results.
async fn entries(
    client: &StellarRpcClient,
    recorder: &dyn SubmissionRecorder,
    exposure: &ExposedIntent,
    consumer: MainnetConsumer,
    grant: SubmitGrant<Testnet>,
) {
    let _: Result<SubmissionResult, WalletError> = submit_transaction_and_wait(
        client,
        "",
        Duration::ZERO,
        "",
        Some(SubmissionSignerKind::Software),
        Some(recorder),
    )
    .await;
    let _: Result<SubmissionResult, SentByError> = submit_transaction_and_wait_sent_by(
        client,
        "",
        tokio::time::Instant::now(),
        Duration::ZERO,
        "",
        None,
        Some(recorder),
        Some(exposure),
    )
    .await;
    let _: Result<SubmissionResult, WalletError> = submit_authorized_transaction_and_wait(
        client,
        Some(client),
        "",
        Duration::ZERO,
        "",
        None,
        recorder,
        consumer,
        grant,
    )
    .await;
}

fn main() {
    let _ = testnet;
    let _ = mainnet;
    let _ = entries;
}
