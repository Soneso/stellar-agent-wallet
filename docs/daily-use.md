# Daily use

After this page, you can answer a payment that waits for you, check what the agent
did, and stop everything. To change a limit or a recipient, see
[Rules](rules.md#change-a-limit). The examples use the profile `main`;
`stellar-agent profile list` names all. For a normal testnet profile, the variable
`STELLAR_AGENT_PROFILE` can replace `--profile` in most commands. An existing mainnet
profile needs `--profile`.

## Check how much is left

To see how much of each rolling limit and total budget you have used, run

```bash
stellar-agent profile policy usage --profile main --output table
```

You can also ask your agent, "How much of my daily limit is left?"
The agent needs a rule that allows `stellar_policy_usage`. The command works
even if your rules leave the tool out.

Payments with an open result count as used. A daily limit covers the past
24 hours. Signing the rules again restarts the total budget. The wallet checks
each payment when you make it, even if it fits the amount shown.

## Approve a payment

Open the approval page, and leave it running while the agent works:

```bash
stellar-agent approve serve --profile main
```

Your browser opens the list "Pending approvals". Open an entry, compare it
with what you wanted, and choose "Approve payment" or "Reject". On mainnet, the
button is "Approve with passkey". Then tell your agent to go on.

The wallet takes these four from the payment itself, not from what the agent
says about it:

- **Amount and asset**: the amount you expect, and really USDC or XLM. Anyone can
  create an asset with a known name. For a known asset, compare the address
  behind the name.
- **Destination**: compare the whole address with one you got from the recipient,
  not with one your agent gave you. Similar beginnings and endings are a common
  trick.
- **Memo**: needed for most exchanges. A wrong memo can lose the money.
- **Network**: `stellar:mainnet` is real money.

On a protected profile, the page also shows "Reference from the agent". The
agent chose this text, and the wallet does not check it. Use it only to tell
similar payments apart. If it says "could not be read", the wallet could not
read its record.

Reject what you did not expect, and ask your agent why. An entry
marked "INCONSISTENT" cannot be approved: what was stored does not match the
payment.

A waiting payment expires, normally after a day. On mainnet, an approved payment
must run within 15 minutes. If it is too late, the agent asks again.

`stellar-agent approve list --profile main` shows what waits, without a browser.
On a protected profile, `resolved` also holds the revoked requests, and those that
can no longer be sent because you signed the rules again or changed the signer. If
the wallet cannot read the spending window, the table says so and JSON includes
`"revocations_checked": false`. If it cannot read your rules or verify the signer,
such a request stays open.

To take back a waiting approval and free one of the 16 waiting places, run

```bash
stellar-agent approve revoke --profile main --id APPROVAL_ID
```

A revoke cannot cancel a payment already sent. Rotating the nonce key does not
stop a protected payment either. The agent can still commit by business ID.
Use `stellar-agent profile halt` to stop the profile.

If you sign the rules again, check `stellar-agent approve status APPROVAL_ID --profile main`.
A pending approval with reason `policy_resigned` cannot be given. If you rotated the
attestation key, a given approval can show `attestation_invalid`. For an action
that has never been sent or attempted, the agent must prepare it again with
another business ID.

## Approve from another device

You can open the approval page to your phone. This needs a computer name that the
phone can reach, for example in your home network or VPN. Do not open the page to
the whole internet; the firewall is your part.

### On a testnet profile

For a rehearsal, follow the steps for [mainnet](#on-a-mainnet-profile), with
`rehearsal` in place of `main` in every command and path.

1. Put this into a file `remote.toml`, with your computer's name:

   ```toml
   [remote_approval]
   enabled = true
   bind = "0.0.0.0:8443"
   rp_id = "wallet.example.com"
   ```

2. Add it to the profile and start the page:

   ```bash
   stellar-agent profile apply-fragment --profile practice < remote.toml
   stellar-agent approve serve --profile practice --remote --confirm-remote-exposure
   ```

3. The wallet made the certificate of the page itself, so the phone must learn to
   trust it. Install `remote-approval-tls/practice-cert.pem` from the
   [wallet folder](settings.md#where-the-files-are) on the phone, and compare its
   fingerprint with the one in the terminal.
4. On the phone, open `https://wallet.example.com:8443/enroll` and create a passkey.
5. The page shows a command. Run it in a second terminal on the computer with the
   wallet.
6. Add the id of the passkey to `remote.toml`, as `allowed_credentials = ["..."]`,
   and run the first command of step 2 again. The open page accepts the passkey
   from then on, at `https://wallet.example.com:8443`.

### On a mainnet profile

Make a certificate, and install `cert.pem` on the phone as in step 3 above:

```bash
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 365 -subj /CN=wallet.example.com -addext subjectAltName=DNS:wallet.example.com -addext basicConstraints=critical,CA:TRUE -keyout key.pem -out cert.pem
chmod 600 key.pem
```

1. Write `remote.toml` as above, and add the certificate with full paths:

   ```toml
   cert_path = "/full/path/to/cert.pem"
   key_path = "/full/path/to/key.pem"
   ```

2. Add it to the profile, and close an approval page that is still open:

   ```bash
   stellar-agent profile apply-fragment --profile main < remote.toml
   ```

3. Add two lines below `[protections]` in the rules file:

   ```toml
   approval_origin = "https://wallet.example.com:8443"
   approval_cert_spki_sha256 = "..."
   ```

   This prints the second value for your certificate, after the `=`:

   ```bash
   openssl x509 -in cert.pem -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256
   ```

4. Create a new passkey for this address, with the full path of the rules file. Open
   the printed address on the phone, type the code from the terminal there, and then
   the code from the phone into the terminal:

   ```bash
   stellar-agent approve credential enroll --profile main --origin-from "/full/path/to/policies/main.toml"
   ```

5. Enrollment appends the new passkey to this file. Remove the old entry from
   `approval_credentials`. Compare the remaining fingerprints with your enrollment
   answers when you [sign the rules](rules.md#change-a-limit). Restart the agent
   program and start the page with this command.

   ```bash
   stellar-agent approve serve --profile main --remote --confirm-remote-exposure
   ```

From then on, you approve only at this address, also on the computer itself. After
every new signature of the rules, start the page again.

A session on another device ends after 30 minutes. A new certificate key needs a
new value in the rules and a new signature.

## Check the log

The log records the payments that were sent, the signatures that the agent got, approvals,
stops, and key changes, among other things. It does not record what the agent only read,
or that you signed new rules. Choose the profile explicitly to check
its log, signatures, anchor, and queue. A path alone checks only the chain. With
a profile and a copy at another path, the anchor and queue commitment are skipped.

```bash
stellar-agent audit verify --profile main --output table
```

These lines mean that the file fits what the wallet signed and remembers:

```text
anchor.status: verified
hmac_verified: true
entry_tags_verified: true
```

In a log that was started anew, `entry_tags_verified` stays `false` until the wallet
writes the next entry.

Also read the `warnings`. Somebody who can change the log and the keyring together
can still hide something. If the command reports an error, see
[The log does not verify](when-something-goes-wrong.md#the-log-does-not-verify).

To look up one payment:

```bash
stellar-agent tx status TRANSACTION_HASH --profile main
```

This shows the balance in XLM and USDC, with the address from `profile show`:

```bash
stellar-agent balances --profile main --account G... --asset USDC:GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN
```

## Stop everything

```bash
stellar-agent profile halt main --reason "agent acts strangely"
```

From the next action on, the wallet signs and sends nothing for this profile, even
if the agent keeps running. A payment that is already on its way still arrives.
The stop holds for one profile, so repeat it for each one you use.

To lift it:

```bash
stellar-agent profile resume main
```

A program that runs as your user can lift the stop too. If you no longer trust the
agent or the computer, also close the agent program. Then move the money to
another account, with the payment key from your backup and another wallet on
another computer.
