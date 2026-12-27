# Approve from another device

Read when the owner wants to approve payments from a phone or a second computer.

The device must reach the computer with the wallet by a name, for example in the home
network or a VPN. Do not open the page to the whole internet, and do not change a firewall
or router without the owner's word. The page for the owner is
[Approve from another device](https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/daily-use.md#approve-from-another-device).

Ask for the name first. In the examples, it is `wallet.example.com`. A passkey belongs to
one name, so a later change of the name needs a new passkey.

## Testnet profile

A rehearsal profile follows the steps for mainnet below, with `rehearsal` in place of `main`.

1. **Agent.** Write `remote.toml`:

   ```toml
   [remote_approval]
   enabled = true
   bind = "0.0.0.0:8443"
   rp_id = "wallet.example.com"
   ```

   **Owner.** Add the file to the profile:

   ```bash
   stellar-agent profile apply-fragment --profile practice < "/full/path/to/remote.toml"
   ```

2. **Owner.** Start the page and leave it running. It prints the address and the
   fingerprint of its certificate:

   ```bash
   stellar-agent approve serve --profile practice --remote --confirm-remote-exposure
   ```

3. **Owner.** Install `remote-approval-tls/practice-cert.pem` from the
   [wallet folder](https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/settings.md#where-the-files-are)
   on the phone, because the wallet made this certificate itself. Compare the fingerprint
   with the terminal.
4. **Owner.** Open `https://wallet.example.com:8443/enroll` on the phone and create a
   passkey. The page shows a command. Run it as shown in a second terminal on the computer.
5. **Agent.** Add the id of the passkey to `remote.toml`, inside the table. The owner
   adds the file again as in step 1. The open page then accepts the passkey:

   ```toml
   allowed_credentials = ["..."]
   ```

Check: the owner opens `https://wallet.example.com:8443` on the phone and approves a test
payment there.

## Mainnet profile

The profile must already work as in [mainnet.md](mainnet.md). The owner also needs a
certificate for the name that the phone trusts. Only their user may read its key file
(`chmod 600 key.pem`). Do not open this file.

1. **Agent.** Write `remote.toml` with full paths:

   ```toml
   [remote_approval]
   enabled = true
   bind = "0.0.0.0:8443"
   rp_id = "wallet.example.com"
   cert_path = "/full/path/to/cert.pem"
   key_path = "/full/path/to/key.pem"
   ```

   **Owner.** Close an open approval page, then add the file to the profile:

   ```bash
   stellar-agent profile apply-fragment --profile main < "/full/path/to/remote.toml"
   ```

2. **Agent.** Add two lines below `[protections]` in `policies/main.toml`. The command
   prints the second value after the `=`:

   ```toml
   approval_origin = "https://wallet.example.com:8443"
   approval_cert_spki_sha256 = "..."
   ```

   ```bash
   openssl x509 -in cert.pem -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256
   ```

3. **Owner.** Create a new passkey for this name. The one from the computer does not work
   there. The terminal prints an address and a code. Open the address on the phone, type
   the code there, and type the code from the phone into the terminal:

   ```bash
   stellar-agent approve credential enroll --profile main --origin-from "/full/path/to/policies/main.toml"
   ```

4. **Owner.** Enrollment adds the new passkey to the file you named. Remove the old
   entry from `approval_credentials`. Compare all remaining fingerprints with your
   enrollment answers before you [sign](rules.md#change-rules-later).
5. **Owner.** Start the page, now and after every later signature:

   ```bash
   stellar-agent approve serve --profile main --remote --confirm-remote-exposure
   ```

Tell the owner: from now on, they approve only at this address, also on the computer
itself. A session on the phone ends after 30 minutes. A certificate with a new key needs a
new second value in step 2 and a new signature.
