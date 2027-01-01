// The loopback server's half of the page script: its poll address, its headers
// and its decision endpoints. A page loads it after /static/app-shared.js.
//
// /static/session-bootstrap.js stored the session proof in this tab's
// sessionStorage. The server refuses a state-changing request without it. The
// background poll does not extend the session; a trusted user interaction does,
// through POST /session/activity.

(function () {
  "use strict";

  var shared = stellarAgentApproval;

  var PROOF_KEY = "stellar-agent-approval-session-proof";
  var ACTIVITY_AT_KEY = "stellar-agent-approval-session-activity-at";
  var ACTIVITY_INTERVAL_MS = 60000;
  var ACTIVITY_EVENTS = ["pointerdown", "keydown", "wheel", "touchstart"];

  function storageGet(key) {
    try {
      return window.sessionStorage.getItem(key);
    } catch (e) {
      return null;
    }
  }

  function storageSet(key, value) {
    try {
      window.sessionStorage.setItem(key, value);
    } catch (e) {
      /* the throttle falls back to this page load */
    }
  }

  function readProof() {
    var proof = storageGet(PROOF_KEY);
    return typeof proof === "string" && proof.length > 0 ? proof : null;
  }

  // Extends the session on a trusted user interaction. The time of the last
  // send is in sessionStorage, so opening another page does not reset the
  // throttle. `keepalive` lets the request finish when the interaction leaves
  // the page.
  function watchActivity(activityCsrf) {
    var proof = readProof();
    if (!proof || typeof activityCsrf !== "string" || activityCsrf.length === 0) {
      return;
    }
    var lastSent = Number(storageGet(ACTIVITY_AT_KEY)) || 0;
    function onInteraction(event) {
      if (!event || event.isTrusted !== true) {
        return;
      }
      var now = Date.now();
      if (now - lastSent < ACTIVITY_INTERVAL_MS) {
        return;
      }
      lastSent = now;
      storageSet(ACTIVITY_AT_KEY, String(now));
      fetch("/session/activity", {
        method: "POST",
        keepalive: true,
        headers: { "X-Stellar-Approval-CSRF": activityCsrf, "X-Session-Proof": proof },
      }).catch(function () {
        /* the next interaction after the interval retries */
      });
    }
    for (var i = 0; i < ACTIVITY_EVENTS.length; i++) {
      document.addEventListener(ACTIVITY_EVENTS[i], onInteraction, { capture: true, passive: true });
    }
  }

  // Posts a decision and renders the answer. A refusal has its own style, so
  // the operator cannot read it as a success. A decision whose answer is lost
  // may be recorded, and its text says so. Only a final answer ends the page, so
  // the operator can try again after any other. Without the session proof nothing
  // is sent, because the server would refuse the decision.
  //
  // An approve sends the view digest of the page in `body`, so the server
  // attests only the request that the page shows.
  function post(url, csrf, result, body) {
    var proof = readProof();
    if (!proof) {
      result.className = "result refused";
      result.textContent =
        "Not recorded: this tab has no wallet session. Use the tab the " +
        "command opened, or restart it for a new link.";
      shared.setPageState("error");
      return;
    }
    result.className = "result";
    result.textContent = "Working…";
    shared.setPageState("busy");
    var init = {
      method: "POST",
      headers: {
        "X-Stellar-Approval-CSRF": csrf,
        "X-Session-Proof": proof,
        Accept: "application/json",
      },
    };
    if (body !== undefined) {
      init.headers["Content-Type"] = "application/json";
      init.body = JSON.stringify(body);
    }
    fetch(url, init)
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
        shared.renderRefusal(result, res.data, "HTTP " + res.status);
        shared.setPageState("error");
      })
      .catch(function (e) {
        if (shared.isFinished()) {
          return;
        }
        console.error("stellar-agent approval: decision request failed", e);
        result.className = "result refused";
        result.textContent = shared.NO_ANSWER;
        shared.setPageState("error");
      });
  }

  function startDetail(island) {
    var result = document.getElementById("result");
    var nonce = encodeURIComponent(island.nonce);
    var csrf = island.csrf;
    var viewDigest = island.view_digest;

    shared.refreshTimestamps();
    setInterval(shared.refreshTimestamps, shared.TIMESTAMP_REFRESH_MS);

    var approveBtn = document.getElementById("approve-btn");
    if (approveBtn) {
      approveBtn.addEventListener("click", function () {
        post("/approval/" + nonce + "/approve", csrf, result, { view_digest: viewDigest });
      });
    }
    var rejectBtn = document.getElementById("reject-btn");
    if (rejectBtn) {
      rejectBtn.addEventListener("click", function () {
        post("/approval/" + nonce + "/reject", csrf, result);
      });
    }
  }

  var inboxIsland = shared.readIsland("pending-data");
  if (inboxIsland) {
    watchActivity(inboxIsland.activity_csrf);
    shared.startInbox(
      inboxIsland,
      "/pending.json?include_expired=" + (inboxIsland.include_expired ? 1 : 0)
    );
    return;
  }
  var detailIsland = shared.readIsland("approval-data");
  if (detailIsland) {
    watchActivity(detailIsland.activity_csrf);
    startDetail(detailIsland);
  }
})();
