use stellar_agent_network::{MainnetSubmitGrant, SubmitGrant, Testnet};

fn substitute(grant: SubmitGrant<Testnet>) -> MainnetSubmitGrant {
    grant
}

fn main() {}
