// Page script of the remote approval server's login page: the passkey login
// ceremony, then the navigation to the inbox.
//
// The page needs no session, because this ceremony creates it: the server sets
// the session cookie in its answer to the assertion.
//
// The login page of a signed-origin listener carries a #login-destination
// island. There the ceremony uses the relying party the challenge names, and
// success leads to the destination of the island.

(function () {
  "use strict";

  // The WebAuthn ceremony timeout in milliseconds, and how many times a login
  // starts again after the server answered that its store is busy. The server
  // may have spent the challenge by then, so each retry needs a new challenge
  // and another passkey prompt.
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
