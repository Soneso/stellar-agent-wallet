// Stellar Agent Wallet, remote-approval login-page browser glue.
//
// Same-origin, no build step. Served ungated at GET /static/login.js and, on
// a signed-origin listener, at GET /static/signed-login.js: the passkey login
// ceremony IS the authentication step, so there is no session yet for this
// script to run behind. Runs the WebAuthn login ceremony (mints a single-use
// login challenge, invokes navigator.credentials.get, posts the resulting
// assertion) and on success navigates to /inbox (the server has already set
// the session cookie by the time the POST resolves). A signed-origin page
// carries a #login-destination island: there the ceremony uses the relying
// party the challenge names and navigates to the island's destination.

(function () {
  "use strict";

  // The WebAuthn ceremony timeout in milliseconds, and how often a busy
  // server answer is retried.
  var WEBAUTHN_TIMEOUT_MS = 60000;
  var MAX_BUSY_RETRIES = 3;

  function b64urlToBytes(b64url) {
    var b64 = b64url.replace(/-/g, "+").replace(/_/g, "/");
    var pad = b64 + "=".repeat((4 - (b64.length % 4)) % 4);
    var bin = atob(pad);
    var bytes = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) {
      bytes[i] = bin.charCodeAt(i);
    }
    return bytes;
  }

  function bytesToB64url(bytes) {
    var bin = "";
    var arr = new Uint8Array(bytes);
    for (var i = 0; i < arr.length; i++) {
      bin += String.fromCharCode(arr[i]);
    }
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function assertionToWire(assertion) {
    return {
      id: assertion.id,
      response: {
        authenticator_data: bytesToB64url(assertion.response.authenticatorData),
        client_data_json: bytesToB64url(assertion.response.clientDataJSON),
        signature: bytesToB64url(assertion.response.signature),
      },
    };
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

  // The #login-destination island of a signed-origin login page, which
  // follows this script's tag and is read once the operator clicks.
  function destinationIsland() {
    return document.getElementById("login-destination");
  }

  function login(retries) {
    setStatus("Requesting challenge\u2026", "busy");
    return fetch("/login/challenge", { method: "POST" })
      .then(function (resp) {
        if (!resp.ok) {
          throw new Error("challenge_failed");
        }
        return resp.json();
      })
      .then(function (body) {
        var publicKey = {
          challenge: b64urlToBytes(body.challenge),
          userVerification: "required",
          timeout: WEBAUTHN_TIMEOUT_MS,
        };
        if (destinationIsland()) {
          publicKey.rpId = body.rp_id;
        }
        return navigator.credentials.get({ publicKey: publicKey });
      })
      .then(function (assertion) {
        setStatus("Verifying\u2026", "busy");
        return fetch("/login/assertion", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ assertion: assertionToWire(assertion) }),
        });
      })
      .then(function (resp) {
        if (resp.status === 503) {
          return resp.json().then(function (body) {
            if (body.error === "store_busy" && body.retriable === true) {
              if (retries > 0) {
                return login(retries - 1);
              }
              throw new Error("store_busy");
            }
            throw new Error("login_failed");
          });
        }
        if (!resp.ok) {
          throw new Error("login_failed");
        }
        setStatus("Signed in.", "ok");
        var island = destinationIsland();
        window.location.href = island ? JSON.parse(island.textContent).destination : "/inbox";
      })
      .catch(function (error) {
        var message = error.message === "store_busy"
          ? "Wallet is busy. Try again."
          : "Sign-in failed. Try again.";
        setStatus(message, "error");
      });
  }

  var btn = document.getElementById("login-btn");
  if (btn) {
    btn.addEventListener("click", function () {
      login(MAX_BUSY_RETRIES);
    });
  }
})();
