// Stellar Agent Wallet, remote-approval passkey enrollment helper page.
//
// Same-origin, no build step. Served ungated at GET /static/enroll.js: like
// the login ceremony, enrollment must run before any session exists. Runs
// navigator.credentials.create() against THIS origin's rp_id (read from the
// #enroll-data island; a browser accepts the page host or a registrable suffix
// of it as rp_id, but this listener answers only at its configured host and
// port, and that host is the rp_id) and displays the resulting credential
// id, SEC1-uncompressed public key, and a best-effort seeded sign count for
// manual entry into the loopback-only `approve operator enroll` CLI command.
// The island also holds the profile name, already quoted as one shell word.
// This page persists nothing: no route of the remote-approval server accepts
// a new credential.

(function () {
  "use strict";

  // COSE algorithm identifier of ES256 (RFC 9053 section 2.1), the length of
  // the client-side challenge (WebAuthn Level 2 section 13.4.3 asks for at
  // least 16 random bytes) and of the random user handle, in bytes.
  var COSE_ALG_ES256 = -7;
  var CHALLENGE_BYTES = 32;
  var USER_ID_BYTES = 16;

  function b64urlFromBytes(bytes) {
    var bin = "";
    var arr = new Uint8Array(bytes);
    for (var i = 0; i < arr.length; i++) {
      bin += String.fromCharCode(arr[i]);
    }
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function readIsland(id) {
    var el = document.getElementById(id);
    if (!el) {
      return null;
    }
    try {
      return JSON.parse(el.textContent);
    } catch (e) {
      return null;
    }
  }

  // Extracts the uncompressed SEC1 EC point (65 bytes: 0x04 || X || Y) from a
  // P-256 SubjectPublicKeyInfo DER blob, as returned by
  // PublicKeyCredential.response.getPublicKey(). A P-256 SPKI's ASN.1 header
  // (the algorithm identifier for id-ecPublicKey + the prime256v1 OID) is
  // fixed-length, so the raw point is always exactly the LAST 65 bytes.
  function sec1FromSpki(spkiBuf) {
    var bytes = new Uint8Array(spkiBuf);
    return bytes.slice(bytes.length - 65);
  }

  // Extracts the 32-bit big-endian signature counter from authenticatorData
  // bytes [33..37) (rp_id_hash (0..32) + flags (32) + counter (33..37)),
  // the same offsets stellar-agent-approval-remote::verify reads at
  // assertion time. Returns 0 ("counter unsupported", per WebAuthn Level 2)
  // when the browser lacks getAuthenticatorData() rather than parsing the
  // CBOR attestationObject client-side; the seed is best-effort by design
  // (see OperatorApprovalCredential::sign_count rustdoc).
  function extractSignCount(response) {
    if (typeof response.getAuthenticatorData !== "function") {
      return 0;
    }
    var authData = new Uint8Array(response.getAuthenticatorData());
    if (authData.length < 37) {
      return 0;
    }
    return (
      ((authData[33] << 24) |
        (authData[34] << 16) |
        (authData[35] << 8) |
        authData[36]) >>>
      0
    );
  }

  // Sets the operator-visible status line and the page's ceremony state.
  // `state` is one of "busy", "ok", "error"; the stylesheet turns it into the
  // pill's colour and the brand mark's face. Writes are textContent only.
  function setStatus(text, state) {
    var el = document.getElementById("status");
    if (el) {
      el.textContent = text;
      el.setAttribute("data-state", state);
    }
    document.documentElement.setAttribute("data-state", state);
  }

  function labeledOutput(container, label, value, outputId) {
    var wrap = document.createElement("div");
    var lbl = document.createElement("p");
    lbl.textContent = label;
    wrap.appendChild(lbl);
    var area = document.createElement("textarea");
    area.className = "output";
    area.readOnly = true;
    area.rows = 2;
    area.id = outputId;
    area.value = value;
    wrap.appendChild(area);
    container.appendChild(wrap);
  }

  function renderResult(container, rpId, profileWord, credentialIdB64url, pubkeyB64url, signCount) {
    container.textContent = "";

    labeledOutput(container, "Credential id:", credentialIdB64url, "cred-id-output");
    labeledOutput(container, "Public key:", pubkeyB64url, "pubkey-output");
    labeledOutput(container, "Sign count (seed):", String(signCount), "sign-count-output");

    var cmdLabel = document.createElement("p");
    cmdLabel.textContent = "Run on the wallet host to finish enrollment:";
    container.appendChild(cmdLabel);

    var cmd = document.createElement("textarea");
    cmd.className = "output";
    cmd.readOnly = true;
    // One row for each line of the command: a long line scrolls and does not wrap.
    cmd.rows = 6;
    cmd.wrap = "off";
    cmd.id = "enroll-command-output";
    cmd.value =
      "stellar-agent approve operator enroll --profile " + profileWord + " \\\n" +
      "  --credential-id " + credentialIdB64url + " \\\n" +
      "  --public-key " + pubkeyB64url + " \\\n" +
      "  --rp-id " + rpId + " \\\n" +
      "  --label \"my-device\" \\\n" +
      "  --sign-count " + signCount;
    container.appendChild(cmd);
  }

  function enroll(island) {
    setStatus("Creating passkey\u2026", "busy");
    var challenge = crypto.getRandomValues(new Uint8Array(CHALLENGE_BYTES));
    var userId = crypto.getRandomValues(new Uint8Array(USER_ID_BYTES));
    return navigator.credentials
      .create({
        publicKey: {
          rp: { id: island.rp_id, name: "Stellar Agent Wallet" },
          user: { id: userId, name: "operator", displayName: "Operator" },
          challenge: challenge,
          pubKeyCredParams: [{ type: "public-key", alg: COSE_ALG_ES256 }],
          authenticatorSelection: {
            residentKey: "required",
            userVerification: "required",
          },
        },
      })
      .then(function (credential) {
        var credentialId = b64urlFromBytes(credential.rawId);
        var pubkey = b64urlFromBytes(sec1FromSpki(credential.response.getPublicKey()));
        var signCount = extractSignCount(credential.response);
        setStatus("Passkey created. Copy the values below.", "ok");
        renderResult(
          document.getElementById("result"),
          island.rp_id,
          island.profile_word,
          credentialId,
          pubkey,
          signCount
        );
      })
      .catch(function () {
        setStatus("Passkey creation failed. Try again.", "error");
      });
  }

  var island = readIsland("enroll-data");
  var btn = document.getElementById("enroll-btn");
  if (btn && island) {
    btn.addEventListener("click", function () {
      enroll(island);
    });
  }
})();
