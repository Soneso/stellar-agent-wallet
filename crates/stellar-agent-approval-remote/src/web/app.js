// Stellar Agent Wallet, remote-approval post-authentication browser glue.
//
// Same-origin, no build step. Served behind the session cookie at
// GET /static/app.js, and loaded AFTER /static/app-shared.js, which carries the
// rendering and base64url helpers both approval surfaces share; this file holds
// only what is specific to the remote server: its CSRF header and the
// per-action passkey ceremony.
// Loaded on both the inbox shell and the per-approval detail page; detects
// which page it is on by the presence of the corresponding JSON data island
// (#pending-data or #approval-data).
//
// Inbox: reads #pending-data and hands it to the shared startInbox with this
// server's poll address.
//
// Detail: reads #approval-data (nonce, CSRF value and view digest) and wires
// the Approve / Reject buttons to the full per-action ceremony: mint a
// challenge bound to THIS approval (POST /approval/<nonce>/challenge; an
// approve sends the view digest the page rendered, so the challenge binds the
// terms shown here), run navigator.credentials.get over it, then POST the
// resulting assertion to /approval/<nonce>/decision. A fresh passkey assertion
// is required for every approve or reject, not just for login.
//
// # DOM discipline
//
// Every node is built with createElement and filled with textContent. Nothing
// here assigns innerHTML or inserts markup, so no server-supplied value can
// become an element regardless of what it contains.

(function () {
  "use strict";

  var shared = stellarAgentApproval;
  var CSRF_HEADER = "x-stellar-remote-approval-csrf";
  // The WebAuthn ceremony timeout in milliseconds.
  var WEBAUTHN_TIMEOUT_MS = 60000;

  function assertionToWire(assertion) {
    return {
      id: assertion.id,
      response: {
        authenticator_data: shared.b64urlEncode(assertion.response.authenticatorData),
        client_data_json: shared.b64urlEncode(assertion.response.clientDataJSON),
        signature: shared.b64urlEncode(assertion.response.signature),
      },
    };
  }

  // ── Detail / per-action ceremony ──────────────────────────────────────

  // Mints a challenge bound to THIS approval, signs it with the operator's
  // passkey, then posts the decision. A failed challenge request skips the
  // passkey prompt. A failed decision request follows signing. Both HTTP errors
  // render as refusals, so the operator cannot read them as success. A decision
  // whose answer is lost may be recorded, and its text says so.
  function decide(nonce, csrf, decision, viewDigest, result) {
    result.className = "result";
    result.textContent = "Requesting challenge…";
    shared.setPageState("busy");
    var encodedNonce = encodeURIComponent(nonce);
    var decisionSent = false;
    var mintHeaders = {};
    mintHeaders[CSRF_HEADER] = csrf;
    var mint = { method: "POST", headers: mintHeaders };
    if (decision === "approve") {
      mintHeaders["content-type"] = "application/json";
      mint.body = JSON.stringify({ view_digest: viewDigest });
    }
    function refuse(res) {
      shared.renderRefusal(result, res.data, "HTTP " + res.status);
      shared.setPageState("error");
    }
    return fetch("/approval/" + encodedNonce + "/challenge", mint)
      .then(shared.readReply)
      .then(function (minted) {
        if (!minted.ok) {
          refuse(minted);
          return;
        }
        result.textContent = "Waiting for passkey…";
        return navigator.credentials
          .get({
            publicKey: {
              challenge: shared.b64urlDecode(minted.data.challenge),
              userVerification: "required",
              timeout: WEBAUTHN_TIMEOUT_MS,
            },
          })
          .then(function (assertion) {
            result.textContent = "Working…";
            var headers = { "content-type": "application/json" };
            headers[CSRF_HEADER] = csrf;
            var body = JSON.stringify({
              decision: decision,
              assertion: assertionToWire(assertion),
            });
            decisionSent = true;
            return fetch("/approval/" + encodedNonce + "/decision", {
              method: "POST",
              headers: headers,
              body: body,
            });
          })
          .then(shared.readReply)
          .then(function (res) {
            if (res.ok) {
              shared.renderResult(result, res.data);
              shared.setPageState("ok");
              return;
            }
            refuse(res);
          });
      })
      .catch(function (e) {
        console.error("stellar-agent approval: decision ceremony failed", e);
        result.className = "result refused";
        result.textContent = decisionSent
          ? shared.NO_ANSWER
          : "Not recorded: the request failed. Reload this page and try again.";
        shared.setPageState("error");
      });
  }

  function startDetail(island) {
    var result = document.getElementById("result");
    var nonce = island.nonce;
    var csrf = island.csrf;
    var viewDigest = island.view_digest;

    shared.refreshTimestamps();
    setInterval(shared.refreshTimestamps, shared.TIMESTAMP_REFRESH_MS);

    var approveBtn = document.getElementById("approve-btn");
    if (approveBtn) {
      approveBtn.addEventListener("click", function () {
        decide(nonce, csrf, "approve", viewDigest, result);
      });
    }
    var rejectBtn = document.getElementById("reject-btn");
    if (rejectBtn) {
      rejectBtn.addEventListener("click", function () {
        decide(nonce, csrf, "reject", null, result);
      });
    }
  }

  var inboxIsland = shared.readIsland("pending-data");
  if (inboxIsland) {
    shared.startInbox(inboxIsland, "/pending.json");
  } else {
    var detailIsland = shared.readIsland("approval-data");
    if (detailIsland) {
      startDetail(detailIsland);
    }
  }
})();
