- Share authorization storage over sealed chain and use markers, retaining the
  existing mainnet aliases and private construction barriers. Testnet storage
  and observations work in both builds; protected Testnet execution stays latched.
  The stored Mainnet marker remains uninhabited without `mainnet-write`.
  The consuming Soroban transition relinquishes signing authority and need not
  produce a signature.
