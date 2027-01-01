# How it works

After this page, you can decide whether you trust the wallet with your money.

## The parts

- **The program** `stellar-agent` runs on your computer. There is no account with
  us and no server of ours.
- **The server for the agent** is the same program. Your agent program starts it
  and gets a list of tools, such as "pay" or "show the balance".
- **The approval page** is a web page that the program shows on your computer.
- **The Stellar network** is reached through RPC providers that you choose:
  companies whose servers read the network and send to it.

## Where the keys are

| Key | What it can do | Where it is |
|---|---|---|
| Payment key | Send money from the account | In the keyring of your system. The wallet reads it to sign, and no tool gives it to the agent. |
| Owner key | Make rules valid | With you. The wallet stores only the public part. |
| Passkey | Approve a payment | On your device or in your password manager |

The payment key alone moves the money: the Stellar network does not know your rules.
Whoever gets this key does not need the wallet.

## From the request to the payment

1. The agent asks for a payment. The wallet builds the transaction itself.
2. The wallet checks it against your signed rules. It refuses, goes on, or waits
   for you.
3. If it waits, you see the payment on the approval page. Your answer holds for
   exactly this payment. If the amount or the recipient changes, it is a new one.
4. On mainnet, the second provider confirms what the first one said, where
   the amount or the kind of payment requires it.
5. The wallet checks the rules and the emergency stop again, signs, and sends.
6. The log gets an entry.

## What each barrier stops

| Barrier | It stops | It does not stop |
|---|---|---|
| Rules | Too much money, wrong recipients | Useless payments within your limits |
| Owner signature | An agent that changes its own rules | Somebody who has the owner key |
| Approval with a passkey (mainnet) | An agent or program that approves for you | You, when you approve without looking |
| Approval in the terminal or browser (testnet) | An agent that has only the tools of the wallet | A program that can run commands as your user |
| Second provider (mainnet) | One provider that lies about the network | Two that lie in the same way |
| Emergency stop | Every further signature | A program that runs as your user and lifts it |
| Log | Most hidden changes to its entries | The payment itself: it only shows it afterward |

## What the wallet cannot do

The [README](../README.md#what-it-protects-you-from-and-what-not) lists the most
important limits. Beyond them, the wallet cannot judge a seller: it knows the address
and the amount, not whether you get what you paid for.

## What works on mainnet

On mainnet, the wallet does payments, payments for web services with x402, claims of
money that waits for you, agreements to hold an asset, and new accounts. Trading,
yield vaults, smart accounts, and MPP work on testnet only. Both x402 and MPP
[pay web services per request](paid-services.md). Smart accounts are
experimental and will be rebuilt, so build nothing lasting on them.

## Check it yourself

The [source code](https://github.com/Soneso/stellar-agent-wallet) is open.
[Verifying releases](verifying-releases.md) shows how to check that your download
was built from it.
