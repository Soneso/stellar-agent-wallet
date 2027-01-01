// Page script of the remote approval server's passkey enrollment page.
//
// It creates a passkey for the rp_id of the #enroll-data island and shows the
// credential ID, the public key, and a sign count. The operator passes them to
// `approve operator enroll` on the wallet host. The page sends and stores
// nothing: no route of the server accepts a new credential.
//
// The island also holds the profile name for that command, already quoted as
// one shell word.
//
// The page needs no session, because enrollment comes before any session.
//
// A browser accepts the page host or a parent domain of it as rp_id. The
// listener answers only at its configured host and port, and that host is the
// rp_id.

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

  // Returns the uncompressed SEC1 point (65 bytes: 0x04 || X || Y) of a P-256
  // SubjectPublicKeyInfo DER blob, as getPublicKey() returns it. The ASN.1
  // header of a P-256 key has a fixed length and the point follows it, so the
  // point is the last 65 bytes.
  function sec1FromSpki(spkiBuf) {
    var bytes = new Uint8Array(spkiBuf);
    return bytes.slice(bytes.length - 65);
  }

  // Returns the signature counter, the big-endian 32-bit value at bytes 33 to
  // 36 of the authenticator data, after the RP ID hash (32) and the flags (1).
  // Returns 0, the value of an authenticator without a counter, when the
  // browser lacks getAuthenticatorData(). The seed is best-effort by design;
  // OperatorApprovalCredential::sign_count states the effect.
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

  // Sets the status line and the page's ceremony state, one of "busy", "ok",
  // and "error". The text goes in as textContent, never as markup. The
  // stylesheet turns the state into the pill's color and the brand mark's
  // face.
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
