// Runs the registration ceremony of the enrollment page, on loopback and at a
// signed origin.
//
// The exchange that opened the session stored a session proof in this tab's
// sessionStorage. Both POSTs carry it. A tab without it starts no ceremony,
// because the server would refuse the requests.
//
// The page computes the confirmation code from the server's challenge and from
// the credential that its own ceremony created, never from a credential that
// the server names. The operator types the code at the terminal, which enrolls
// or exports the credential only when the codes match.
//
// The code is the first 16 hex digits of SHA-256 over the code domain, the
// challenge, the length of the credential ID (u32, big-endian), the credential
// ID and the SEC1 key, in groups of four.
//
// The server renders the purpose into data-purpose; the page never reads it
// from the URL. It selects the proof key and the code domain, so a code of one
// purpose never confirms the other.

(function () {
  "use strict";

  // Length of the random WebAuthn user handle (user.id) in bytes; WebAuthn
  // Level 2 section 5.4.3 allows at most 64.
  var USER_HANDLE_BYTES = 16;

  var PURPOSES = {
    "remote-operator": {
      proofKey: "stellar-agent-operator-enroll-session-proof",
      codeDomain: "stellar-agent-operator-enrollment-confirmation:v1",
      confirmed:
        "The credential is enrolled only after the terminal accepts the code, and it " +
        "must still be added to this profile's [remote_approval] allowed_credentials " +
        "list before it can approve anything.",
    },
    "mainnet-approval": {
      proofKey: "stellar-agent-mainnet-approval-enroll-session-proof",
      codeDomain: "stellar-agent-mainnet-approval-enrollment-confirmation:v1",
      confirmed:
        "The terminal prints the policy entry only after it accepts the code. The " +
        "credential approves protected writes only after the owner adds it to " +
        "[protections].approval_credentials (legacy [mainnet].approval_credentials " +
        "is also accepted) and signs the policy.",
    },
  };

  // The purpose the server rendered into the data island, or null.
  function readPurpose() {
    var el = document.getElementById("enroll-data");
    var value = el ? el.getAttribute("data-purpose") : null;
    return Object.prototype.hasOwnProperty.call(PURPOSES, value) ? PURPOSES[value] : null;
  }

  function readProof(purpose) {
    try {
      var proof = window.sessionStorage.getItem(purpose.proofKey);
      return typeof proof === "string" && proof.length > 0 ? proof : null;
    } catch (e) {
      return null;
    }
  }

  function b64urlFromBytes(bytes) {
    var bin = "";
    var arr = new Uint8Array(bytes);
    for (var i = 0; i < arr.length; i++) {
      bin += String.fromCharCode(arr[i]);
    }
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function bytesFromB64url(text) {
    var padded = text.replace(/-/g, "+").replace(/_/g, "/");
    while (padded.length % 4 !== 0) {
      padded += "=";
    }
    var bin = atob(padded);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  }

  // The uncompressed SEC1 point (65 bytes) at the end of a P-256
  // SubjectPublicKeyInfo. The server checks it against the key in the
  // attestation object.
  function sec1FromSpki(spkiBuf) {
    var bytes = new Uint8Array(spkiBuf);
    return bytes.slice(bytes.length - 65);
  }

  function confirmationCode(domain, challenge, credentialId, sec1) {
    var length = domain.length + challenge.length + 4 + credentialId.length + sec1.length;
    var input = new Uint8Array(length);
    var offset = 0;
    for (var i = 0; i < domain.length; i++) {
      input[offset++] = domain.charCodeAt(i);
    }
    input.set(challenge, offset);
    offset += challenge.length;
    var idLength = credentialId.length;
    input[offset++] = (idLength >>> 24) & 0xff;
    input[offset++] = (idLength >>> 16) & 0xff;
    input[offset++] = (idLength >>> 8) & 0xff;
    input[offset++] = idLength & 0xff;
    input.set(credentialId, offset);
    offset += credentialId.length;
    input.set(sec1, offset);
    return crypto.subtle.digest("SHA-256", input).then(function (digest) {
      var bytes = new Uint8Array(digest);
      var hex = "";
      for (var j = 0; j < 8; j++) {
        hex += (bytes[j] < 16 ? "0" : "") + bytes[j].toString(16);
      }
      return hex.slice(0, 4) + "-" + hex.slice(4, 8) + "-" + hex.slice(8, 12) + "-" + hex.slice(12, 16);
    });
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

  // `state` is "busy", "ok" or "error"; the stylesheet styles the status pill
  // and the brand mark by it.
  function setStatus(text, state) {
    var el = document.getElementById("status");
    if (el) {
      el.textContent = text;
      el.setAttribute("data-state", state);
    }
    document.documentElement.setAttribute("data-state", state);
  }

  function showCode(code) {
    var el = document.getElementById("confirmation-code");
    if (el) {
      el.textContent = code || "";
      el.hidden = !code;
    }
  }

  // A rejected fetch brings no HTTP answer, usually because the one-shot server
  // has ended. The raw reason goes only to the console.
  function post(island, proof, path, body) {
    return fetch(path, {
      method: "POST",
      credentials: "same-origin",
      headers: {
        "content-type": "application/json",
        "x-stellar-approval-csrf": island.csrfToken,
        "x-session-proof": proof,
      },
      body: JSON.stringify(body),
    }).catch(function (e) {
      console.error("stellar-agent enrollment: request transport failed", e);
      var err = new Error(
        "Error: could not reach the wallet. The link has likely expired."
      );
      // Marks a message that is written for this page. A DOMException from
      // credentials.create() also has a message, which the page does not show.
      err.pageMessage = true;
      throw err;
    });
  }

  function refused(resp) {
    return resp
      .json()
      .catch(function () {
        return null;
      })
      .then(function (body) {
        var err = new Error(
          "Enrollment failed: " + (body && body.error ? body.error : "unknown error")
        );
        err.pageMessage = true;
        throw err;
      });
  }

  function enroll(island, purpose, btn) {
    var labelInput = document.getElementById("label-input");
    var label = labelInput ? labelInput.value.trim() : "";
    if (!label) {
      setStatus("Enter a label first.", "error");
      return;
    }
    var proof = readProof(purpose);
    if (!proof) {
      setStatus(
        "This tab has no wallet session. Use the tab the command opened, or restart it for a new link.",
        "error"
      );
      return;
    }

    btn.disabled = true;
    showCode(null);
    setStatus("Requesting a challenge from the wallet…", "busy");
    var ceremony = {};
    post(island, proof, "/enroll/challenge", {})
      .then(function (resp) {
        if (!resp.ok) {
          return refused(resp);
        }
        return resp.json();
      })
      .then(function (options) {
        ceremony.challenge = bytesFromB64url(options.challenge);
        setStatus("Creating passkey…", "busy");
        return navigator.credentials.create({
          publicKey: {
            rp: { id: options.rp_id, name: "Stellar Agent Wallet" },
            user: {
              id: crypto.getRandomValues(new Uint8Array(USER_HANDLE_BYTES)),
              name: label,
              displayName: label,
            },
            challenge: ceremony.challenge,
            pubKeyCredParams: [{ type: "public-key", alg: options.alg }],
            authenticatorSelection: {
              residentKey: options.resident_key,
              userVerification: options.user_verification,
            },
            attestation: options.attestation,
            timeout: options.timeout_ms,
          },
        });
      })
      .then(function (credential) {
        var response = credential.response;
        var spki = typeof response.getPublicKey === "function" ? response.getPublicKey() : null;
        if (!spki || !response.clientDataJSON || !response.attestationObject) {
          var unusable = new Error(
            "Your authenticator did not return a usable public key. Try a different authenticator."
          );
          unusable.pageMessage = true;
          throw unusable;
        }
        ceremony.credentialId = new Uint8Array(credential.rawId);
        ceremony.sec1 = sec1FromSpki(spki);
        setStatus("Passkey created. Sending it to the wallet…", "busy");
        return post(island, proof, "/enroll/credential", {
          credential_id_b64url: b64urlFromBytes(ceremony.credentialId),
          public_key_sec1_b64: b64urlFromBytes(ceremony.sec1),
          label: label,
          client_data_json: b64urlFromBytes(response.clientDataJSON),
          attestation_object: b64urlFromBytes(response.attestationObject),
        });
      })
      .then(function (resp) {
        if (!resp.ok) {
          return refused(resp);
        }
        return confirmationCode(
          purpose.codeDomain,
          ceremony.challenge,
          ceremony.credentialId,
          ceremony.sec1
        );
      })
      .then(function (code) {
        showCode(code);
        setStatus(
          "Type the code " + code + " at the terminal that started this enrollment. " +
            "The terminal shows the result; this page does not change. " +
            "If it reports an error, run the command again. " + purpose.confirmed,
          "ok"
        );
      })
      .catch(function (e) {
        btn.disabled = false;
        showCode(null);
        setStatus(
          e && e.pageMessage
            ? e.message
            : "Passkey creation failed. Try again.",
          "error"
        );
      });
  }

  var island = readIsland("enroll-data");
  var purpose = readPurpose();
  var btn = document.getElementById("enroll-btn");
  if (btn && island) {
    btn.addEventListener("click", function () {
      if (btn.disabled) {
        return;
      }
      if (!purpose) {
        setStatus("This page names no enrollment purpose. Restart the command for a new link.", "error");
        return;
      }
      enroll(island, purpose, btn);
    });
  }
})();
