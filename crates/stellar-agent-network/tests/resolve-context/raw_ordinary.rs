use stellar_agent_network::mainnet::resolve::{TxSignRequest, resolve_tx_sign};
use stellar_agent_network::{NetworkContext, Testnet};

async fn ordinary<'a>(request: TxSignRequest<'a, Testnet>, context: &'a NetworkContext) {
    let _ = resolve_tx_sign(TxSignRequest { context, ..request }).await;
}

fn main() {}
