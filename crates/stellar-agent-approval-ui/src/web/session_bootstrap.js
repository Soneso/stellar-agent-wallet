// Stores the session proof of a loopback server in this tab and opens the
// landing page.
//
// The page that a successful bootstrap exchange returns carries the proof in
// its #session-bootstrap-data island. sessionStorage is scoped to scheme, host
// and port, but the session cookie only to the host. A service on another
// loopback port can therefore receive the cookie but not read the proof.
//
// If the proof cannot be stored and read back, the page stays here and says so,
// because the server would refuse every action of the next page.
//
// Each storage key admits only its own landing path, so the island cannot send
// the browser elsewhere.

(function () {
  "use strict";

  var FIXED_LANDINGS = [
    ["stellar-agent-approval-session-proof", "/inbox"],
    ["stellar-agent-operator-enroll-session-proof", "/enroll"],
    ["stellar-agent-mainnet-approval-enroll-session-proof", "/enroll"],
  ];
  var CONSENT_KEY = "stellar-agent-mainnet-presence-session-proof";
  var CONSENT_PATH = /^\/approval\/[A-Za-z0-9_-]{22}$/;

  function admitted(storageKey, next) {
    if (typeof next !== "string") {
      return false;
    }
    if (storageKey === CONSENT_KEY) {
      return CONSENT_PATH.test(next);
    }
    for (var i = 0; i < FIXED_LANDINGS.length; i += 1) {
      if (FIXED_LANDINGS[i][0] === storageKey) {
        return FIXED_LANDINGS[i][1] === next;
      }
    }
    return false;
  }

  function fail(text) {
    var status = document.getElementById("bootstrap-status");
    if (status) {
      status.textContent = text;
    }
    document.documentElement.setAttribute("data-state", "error");
  }

  var island = document.getElementById("session-bootstrap-data");
  var data = null;
  try {
    data = island ? JSON.parse(island.textContent) : null;
  } catch (e) {
    data = null;
  }
  if (
    !data ||
    typeof data.proof !== "string" ||
    data.proof.length === 0 ||
    typeof data.storageKey !== "string" ||
    data.storageKey.length === 0 ||
    !admitted(data.storageKey, data.next)
  ) {
    fail("This link could not be opened. Restart the command for a new link.");
    return;
  }

  var stored = false;
  try {
    window.sessionStorage.setItem(data.storageKey, data.proof);
    stored = window.sessionStorage.getItem(data.storageKey) === data.proof;
  } catch (e) {
    stored = false;
  }
  island.textContent = "";
  if (!stored) {
    fail(
      "This browser did not let the wallet keep its session in this tab, so " +
        "no action could be confirmed. Allow site data for this page and " +
        "restart the command for a new link."
    );
    return;
  }

  window.location.replace(data.next);
})();
