use stellar_agent_network::mainnet::resolve::{
    TxSignRequest, resolve_canonical_tx_sign, resolve_tx_sign,
};
use stellar_agent_network::{CheckedWriteContext, Testnet};

async fn ordinary<'a>(request: TxSignRequest<'a, Testnet>, context: &'a CheckedWriteContext<Testnet>) {
    let _ = resolve_tx_sign(TxSignRequest { context, ..request }).await;
}

async fn canonical<'a>(request: TxSignRequest<'a, Testnet>, context: &'a CheckedWriteContext<Testnet>) {
    let _ = resolve_canonical_tx_sign(TxSignRequest { context, ..request }).await;
}

fn main() {
    let _ = ordinary;
    let _ = canonical;
}
