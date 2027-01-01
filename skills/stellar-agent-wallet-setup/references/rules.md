# Choose and change rules

Read when the owner chooses limits for a new profile, wants to change them, or allows a
recipient.

You explain and draft. The owner reads and signs with their own key. For the owner:
[Rules](https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/rules.md).

## From the owner's wish to a preset

Take the first word from what the agent pays for, and the end from how long the owner
leaves it alone: `-day`, `-week`, or `-2weeks`.

| The agent pays for | Preset | Per payment | Most they can lose | Asks above |
|---|---|---|---|---|
| Web services, tiny amounts | `api-` | 0.20 to 0.70 USDC | 2, 20, or 50 USDC | no amount, see below |
| Computing time | `compute-` | 5 to 10 USDC | 20, 120, or 300 USDC | never |
| Purchases | `shop-` | 50 to 140 USDC | 50, 500, or 1,000 USDC | 25 to 70 USDC |
| Invoices | `business-` | 200 to 350 USDC | 400, 2,000, or 5,000 USDC | 100 to 175 USDC |

- If the owner is unsure, take the smaller one. A later change needs one signature.
- Say the loss as a number: "With `api-day`, the agent can waste up to 2 USDC without
  asking you."
- **Addresses that are not listed**: only the `api` presets can allow them, in small
  amounts. Web services with x402 often need this, because each names its own address. What
  goes beyond the limit per payment or per day for such addresses waits for the owner. The
  other presets pay only listed recipients.
- **Total budget**: recommend `yes`. With `no`, the loss can grow week by week.
- **XLM in place of USDC**: add `--asset XLM`. The wallet then asks for the loss and for a
  usual payment.
- No preset lets the agent create accounts, or use MPP, trading, or an anchor.

A preset exists only for a mainnet profile or a rehearsal.

## Change rules later

**Allow a recipient (owner).** This shows the change, asks for the
owner key, and signs. Tell the owner first that this also starts the total
budget at zero again, so the agent can spend it once more. Afterwards, they
restart as in step 5 below. Give them the line of step 4 for the new session first:

```bash
stellar-agent profile policy add-counterparty --profile main --recipient G...
```

**Change a payment limit**, or the amount above which the wallet asks
(`approval-above`). The owner runs this in their terminal for signed
rules. Do not edit the file for them: an edit counts only once the owner has signed it, and a
protected wallet refuses payments until then. You can run it on a draft if your permissions allow it. Leave the
draft unsigned for the owner.

```bash
stellar-agent profile policy set-limit per-day 3 --profile main
```

Choose `per-payment`, `per-day`, `per-week`, `total`, or `approval-above`.
Give a positive amount in the payment asset with up to seven decimal places.
Keep `approval-above` below `per-payment`. The command can add a total budget
or an approval threshold. It never removes a limit.
`total` and `approval-above` do not apply to rules that ask the owner before
every payment.

Have the owner check the asset, issuer, and amounts before entering the owner
key. Explain any warnings. For signed rules, this command signs the change itself:
do not run `sign-policy` afterwards. Signing starts the total budget at zero again.
Give the owner the line for the new session in step 4 below. After signing,
they restart as in step 5.

**Any other change.** Edit rate limits, limits for unlisted recipients,
memos, and the minimum balance by hand.

1. You edit `policies/main.toml` in the
   [wallet folder](https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/settings.md#where-the-files-are).
   Amounts count in the smallest unit: `"10000000"` is 1 USDC. Change the same number in
   all four payment rules, so that no way to pay keeps the old limit: `stellar_pay` and
   `stellar_pay_commit`, where the stricter one wins, and `stellar_x402_create_payment` and
   `stellar_x402_authenticated_payment`, where each counts for its own tool.
   [Change a limit](https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/rules.md#change-a-limit)
   says which part holds which limit, and how the wallet asks before every payment.
2. Check the draft. If something is wrong, the answer says what:

   ```bash
   stellar-agent profile policy-check --profile main < "/full/path/to/policies/main.toml"
   ```

3. Show the owner each line that you changed, in words and as a difference. The edit makes
   the old signature invalid, so the agent cannot pay until the owner signs.
4. Before the owner closes the agent program, give them the commands of this step and this
   line for the new session:

   ```text
   Use the skill stellar-agent-wallet-setup and continue with step 5 of "Any other change" in rules.md.
   ```

   They close it and sign in their terminal. Before `yes`, have them check the network,
   scope, limits, recipients, protections, passkey fingerprints, and each rule's
   decision. `require_approval` always asks. `allow` pays within limits but asks
   above the `approval_above` amount, if set. `any recipient` means no list limits
   who gets the money. `any asset` means no asset allowlist. Other assets may be unlimited.

   They clear the variable even if they cancel. First this line alone:

   ```bash
   printf 'OWNER_KEY: ' && read -rs OWNER_KEY && echo && export OWNER_KEY
   ```

   ```bash
   stellar-agent profile sign-policy --profile main --secret-env OWNER_KEY
   ```

   ```bash
   unset OWNER_KEY
   ```

   Do not touch the file in between. Every signature starts the total budget at zero again.
5. The owner starts the agent program again. A server that still runs refuses every payment
   of a mainnet profile or a rehearsal, and on a normal testnet profile it uses the old rules.
   If they approve from another device, they also restart the approval page.

   Check: `stellar_balances` answers without an error.

If a payment was refused, do not suggest a higher limit as the first answer. Name the
payment, and let the owner decide whether it was right to refuse it.
