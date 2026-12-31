// Page script of the remote approval server: the inbox and the passkey
// ceremony of each decision. The server sends it only to a live session.
//
// /static/app-shared.js must load first; it publishes the helpers this file
// uses. The JSON data island of the page selects the part that runs:
// #pending-data the inbox, #approval-data the detail page.
//
// Every approve and every reject needs a fresh passkey assertion over a
// challenge minted for this approval; the login assertion is not enough. An
// approve sends the view digest the page rendered, so the challenge binds the
// terms shown here.
//
// Server values reach the page as textContent. Nothing here assigns innerHTML
// or inserts markup, so no server value can become an element.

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

  // Mints a challenge bound to this approval, signs it with the operator's
  // passkey, then posts the decision. A failed challenge request skips the
  // passkey prompt. Both HTTP errors render as refusals, so the operator
  // cannot read them as success. A decision whose answer is lost may be
  // recorded, and its text says so. Only a final answer ends the page, so the
  // operator can try again after any other.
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
        shared.requireOpen();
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
            shared.requireOpen();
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
            shared.requireOpen();
            if (res.ok) {
              shared.renderResult(result, res.data);
              shared.setPageState("ok");
              if (shared.isFinal(res.data)) {
                shared.finish(res.data.status);
              }
              return;
            }
            refuse(res);
          });
      })
      .catch(function (e) {
        if (shared.isFinished()) {
          return;
        }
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
