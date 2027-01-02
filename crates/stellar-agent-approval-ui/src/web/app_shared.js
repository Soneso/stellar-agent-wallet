// Approval rendering and the inbox page, shared by the loopback and the remote
// approval server.
//
// Both serve these bytes at /static/app-shared.js (`web::APP_SHARED_JS`), so
// they render an approval the same way. A page loads this file before its own
// script, which reads the one global `stellarAgentApproval`.
//
// No server-supplied value is inserted as markup, so none can become an
// element. Build nodes with createElement and fill them with textContent.
//
// The server renders the terms that the operator consents to. This file formats
// only the inbox rows, the timestamps and the decision results, and it ends the
// buttons of a decided request.

var stellarAgentApproval = (function () {
  "use strict";

  var TEN_MINUTES_MS = 10 * 60 * 1000;
  // Decimal places of a Stellar amount: one unit is 10^7 stroops.
  var STROOP_DECIMALS = 7;
  var MIDDOT = "\u00B7";
  var CHEVRON = "\u203A";
  var POLL_INTERVAL_MS = 2000;
  // Match AGENT_REFERENCE_LABEL in templates.rs. Keep agent text apart from payment facts.
  var AGENT_REFERENCE_LABEL = "Reference from the agent";
  var AGENT_REFERENCE_CLASS = "ap-meta agent-reference";
  var SETTLED_HEADING = "Settled or expired";
  var SESSION_ENDED = "This session has ended. Open the approvals again.";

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

  // A stroop count with its seven decimals. The count is a decimal string,
  // because it can exceed 2^53. Shifting its digits keeps it exact, which a
  // division would not. Returns null for anything but an integer, so a caller
  // can fall back instead of showing a guess.
  function stroopsToDecimal(stroops) {
    var digits = String(stroops === null || stroops === undefined ? "" : stroops).trim();
    var negative = digits.charAt(0) === "-";
    if (negative) {
      digits = digits.slice(1);
    }
    if (!/^[0-9]+$/.test(digits)) {
      return null;
    }
    while (digits.length <= STROOP_DECIMALS) {
      digits = "0" + digits;
    }
    var whole = digits.slice(0, digits.length - STROOP_DECIMALS);
    var fraction = digits.slice(digits.length - STROOP_DECIMALS);
    return (negative ? "-" : "") + whole + "." + fraction;
  }

  // The short code of an asset identifier ("XLM" or "<code>:<issuer>").
  function assetCode(asset) {
    var text = String(asset === null || asset === undefined ? "" : asset);
    var colon = text.indexOf(":");
    return colon === -1 ? text : text.slice(0, colon);
  }

  // Returns null when the amount is absent or not an integer, because a
  // headline "null stroops" would state an amount that the request does not
  // carry.
  function amountText(stroops, asset) {
    var decimal = stroopsToDecimal(stroops);
    if (decimal === null) {
      return null;
    }
    return decimal + " " + assetCode(asset);
  }

  // Compact duration for the inbox column ("45 s", "4 min", "2 h 10 min").
  function shortDuration(ms) {
    var seconds = Math.floor(ms / 1000);
    if (seconds < 60) {
      return seconds + " s";
    }
    var minutes = Math.floor(seconds / 60);
    if (minutes < 60) {
      return minutes + " min";
    }
    var hours = Math.floor(minutes / 60);
    if (hours < 24) {
      var restMinutes = minutes % 60;
      return restMinutes ? hours + " h " + restMinutes + " min" : hours + " h";
    }
    var days = Math.floor(hours / 24);
    var restHours = hours % 24;
    return restHours ? days + " d " + restHours + " h" : days + " d";
  }

  function plural(count, unit) {
    return count + " " + unit + (count === 1 ? "" : "s");
  }

  // Spelled-out duration for the detail page ("4 minutes", "2 hours").
  function longDuration(ms) {
    var seconds = Math.floor(ms / 1000);
    if (seconds < 60) {
      return plural(seconds, "second");
    }
    var minutes = Math.floor(seconds / 60);
    if (minutes < 60) {
      return plural(minutes, "minute");
    }
    var hours = Math.floor(minutes / 60);
    if (hours < 24) {
      var restMinutes = minutes % 60;
      return restMinutes
        ? plural(hours, "hour") + " " + plural(restMinutes, "minute")
        : plural(hours, "hour");
    }
    return plural(Math.floor(hours / 24), "day");
  }

  function pad2(n) {
    return n < 10 ? "0" + n : String(n);
  }

  function clockText(date) {
    return pad2(date.getHours()) + ":" + pad2(date.getMinutes());
  }

  function isoDate(date) {
    return (
      date.getFullYear() + "-" + pad2(date.getMonth() + 1) + "-" + pad2(date.getDate())
    );
  }

  // "today", "yesterday", "tomorrow" or the ISO date, because a bare clock time
  // is ambiguous across a day boundary.
  function dayLabel(date, now) {
    var dayMs = 24 * 60 * 60 * 1000;
    var today = new Date(now.getFullYear(), now.getMonth(), now.getDate()).getTime();
    var that = new Date(date.getFullYear(), date.getMonth(), date.getDate()).getTime();
    if (that === today) {
      return "today";
    }
    if (that === today - dayMs) {
      return "yesterday";
    }
    if (that === today + dayMs) {
      return "tomorrow";
    }
    return isoDate(date);
  }

  function absoluteText(unixMs) {
    var date = new Date(unixMs);
    return dayLabel(date, new Date()) + " " + clockText(date);
  }

  // The approval deadline and remaining time for a live request.
  function remainingText(unixMs) {
    var date = new Date(unixMs);
    var day = dayLabel(date, new Date());
    var when = day === "today" ? clockText(date) : day + " " + clockText(date);
    return when + " (in " + longDuration(unixMs - Date.now()) + ")";
  }

  var KIND_LABELS = {
    payment: "PAYMENT",
    x402_payment: "X402 PAYMENT",
    trustline: "TRUSTLINE",
    claim: "CLAIM",
    mpp_charge: "CHARGE",
    rule_proposal: "RULE PROPOSAL",
    sign_with_passkey: "PASSKEY",
    register_passkey: "PASSKEY",
    toolset_first_invoke_gate: "TOOLSET GATE",
    trustline_clawback_opt_in: "CLAWBACK OPT-IN",
    inconsistent: "INCONSISTENT",
    rejected: "REJECTED",
    consumed: "SPENT",
  };

  // A passkey request runs in the browser bridge and an inconsistent entry
  // cannot be approved, so their pill is amber.
  function isWarnKind(view) {
    var kind = (view.summary || {}).kind;
    return kind === "sign_with_passkey" || kind === "register_passkey" ||
      kind === "inconsistent";
  }

  function kindLabel(view) {
    var kind = (view.summary || {}).kind;
    if (KIND_LABELS.hasOwnProperty(kind)) {
      return KIND_LABELS[kind];
    }
    return String(view.kind_name || "approval").toUpperCase();
  }

  function memoText(memo) {
    if (!memo || memo.kind === "none") return "none";
    if (memo.kind === "text") return 'text "' + memo.value + '"';
    if (memo.kind === "hash" || memo.kind === "return") {
      return memo.kind + " " + memo.value.map(function (byte) {
        return byte.toString(16).padStart(2, "0");
      }).join("");
    }
    return memo.kind + " " + memo.value;
  }

  // The default is for a kind that this build does not know.
  function headlineText(view) {
    var s = view.summary || {};
    switch (s.kind) {
      case "trustline":
        return "Trustline " + s.asset_code + ":" + s.asset_issuer;
      case "payment":
        return (s.dest_asset ? "maximum sent " : "") +
          (amountText(s.amount_stroops, s.asset) || kindLabel(view));
      case "claim":
        return "Claim balance " + s.balance_id_strkey;
      case "mpp_charge":
      case "x402_payment":
        // Base units of an arbitrary token contract, whose decimal scale the
        // wallet does not have here.
        return /^[0-9]+$/.test(String(s.amount))
          ? s.amount + " base units"
          : kindLabel(view);
      case "rule_proposal":
        return s.summary_line;
      case "sign_with_passkey":
        return "Transaction signature";
      case "register_passkey":
        return "New passkey registration";
      case "toolset_first_invoke_gate":
        return "Toolset capability request";
      case "trustline_clawback_opt_in":
        return "Clawback opt-in for " + s.code;
      case "inconsistent":
        return "Inconsistent " + s.original_kind_text;
      case "rejected":
        return "Rejected " + s.original_kind_text;
      case "consumed":
        return "Spent " + s.original_kind_text;
      default:
        return String(view.kind_name || "Approval") + " request";
    }
  }

  function metaText(view) {
    var s = view.summary || {};
    switch (s.kind) {
      case "trustline":
        return "limit " + s.limit_text + " for " + s.holder + " · memo " + memoText(s.memo);
      case "payment":
        return "to " + s.to + (s.dest_asset
          ? " · destination receives at least " + amountText(s.dest_amount_stroops, s.dest_asset) : "") +
          " · memo " + memoText(s.memo);
      case "claim":
        return "source " + s.source + " · fee " + s.fee_stroops +
          " stroops · sequence " + s.seq_num +
          " · asset and amount: not part of the signed claim transaction · memo " + memoText(s.memo);
      case "mpp_charge":
        // Authority and target are separate bound fields; without a separator
        // they would read as one value.
        return s.authority + " " + MIDDOT + " " + s.target + " " + MIDDOT + " " + s.currency;
      case "x402_payment":
        return "to " + s.payee + " " + MIDDOT + " asset " + s.asset;
      case "rule_proposal":
        return s.smart_account_redacted + " " + MIDDOT + " " + s.chain_id;
      case "sign_with_passkey":
      case "register_passkey":
        return s.smart_account_redacted + " " + MIDDOT + " rp " + s.rp_id;
      case "toolset_first_invoke_gate":
        return s.toolset_name + " " + s.package_version + " " + MIDDOT +
          " sha256 " + s.package_shasum_short + " " + MIDDOT +
          " install " + s.install_id + " " + MIDDOT + " requests " + s.capability +
          " " + MIDDOT + " to " + s.destination;
      case "trustline_clawback_opt_in":
        return s.code + " " + MIDDOT + " " + s.asset_issuer;
      case "inconsistent":
        return "cannot be approved";
      case "rejected":
        return "no action required";
      case "consumed":
        return "outcome " + s.outcome + " " + MIDDOT + " reference " + s.tx_hash_redacted;
      default:
        return String(view.kind_name || "");
    }
  }

  // The base account of a muxed payment or toolset gate destination, or null.
  function muxedBase(view) {
    var s = view.summary || {};
    var base = s.kind === "payment" ? s.to_base
      : s.kind === "toolset_first_invoke_gate" ? s.destination_base : null;
    return typeof base === "string" && base !== "" ? base : null;
  }

  var RULES_CHANGED = "rules changed";
  var SIGNER_CHANGED = "signer changed";

  // The word a row shows in place of a deadline once no decision is open, or
  // null while the entry still waits for one.
  function settledWord(view, remaining) {
    if (view.revoked) {
      return "revoked";
    }
    if (view.invalidated_reason === "policy_resigned") {
      return RULES_CHANGED;
    }
    if (view.invalidated_reason === "enrolled_signer_mismatch") {
      return SIGNER_CHANGED;
    }
    var kind = (view.summary || {}).kind;
    if (view.expired || !isFinite(remaining) || remaining <= 0) {
      return "expired";
    }
    if (kind === "rejected") {
      return "rejected";
    }
    if (kind === "consumed") {
      return "spent";
    }
    return view.attested ? "approved" : null;
  }

  function appendExpiry(el, view) {
    el.textContent = "";
    var remaining = Number(view.expires_at_unix_ms) - Date.now();
    var settled = settledWord(view, remaining);
    if (settled !== null) {
      var word = document.createElement("b");
      if (settled === "expired") {
        word.className = "soon";
      }
      word.textContent = settled;
      el.appendChild(word);
      return;
    }
    if (view.summary && view.summary.kind === "inconsistent") {
      // It waits for its owner but cannot be approved, so it has no deadline to
      // approve by.
      return;
    }
    el.appendChild(document.createTextNode("approve within"));
    el.appendChild(document.createElement("br"));
    var value = document.createElement("b");
    if (remaining < TEN_MINUTES_MS) {
      value.className = "soon";
    }
    value.textContent = shortDuration(remaining);
    el.appendChild(value);
  }

  function approvalRow(view) {
    var row = document.createElement("a");
    row.className = "approval";
    row.href = "/approval/" + encodeURIComponent(view.approval_nonce);

    var kind = document.createElement("span");
    kind.className = isWarnKind(view) ? "kind warn" : "kind";
    kind.textContent = kindLabel(view);
    row.appendChild(kind);

    var main = document.createElement("div");
    main.className = "ap-main";
    var title = document.createElement("div");
    title.className = "ap-title";
    title.textContent = headlineText(view);
    main.appendChild(title);
    var meta = document.createElement("div");
    var kindName = (view.summary || {}).kind;
    var base = muxedBase(view);
    meta.className = "ap-meta" + (kindName === "toolset_first_invoke_gate" ? " toolset-gate"
      : kindName === "trustline_clawback_opt_in" ? " clawback-opt-in"
      : kindName === "x402_payment" ? " x402-payment"
      : base ? " muxed" : "");
    meta.textContent = metaText(view);
    main.appendChild(meta);
    if (base) {
      // A muxed destination shows in full, with its base account on its own row.
      var baseRow = document.createElement("div");
      baseRow.className = "ap-meta muxed";
      baseRow.textContent = "base account " + base;
      main.appendChild(baseRow);
    }
    if (view.agent_reference) {
      var reference = document.createElement("div");
      reference.className = AGENT_REFERENCE_CLASS;
      reference.textContent = AGENT_REFERENCE_LABEL + ': "' + view.agent_reference.replaceAll('"', '\\"') + '"';
      main.appendChild(reference);
    }
    row.appendChild(main);

    var expiry = document.createElement("div");
    expiry.className = "ap-exp";
    appendExpiry(expiry, view);
    row.appendChild(expiry);

    var chevron = document.createElement("span");
    chevron.className = "chev";
    chevron.textContent = CHEVRON;
    row.appendChild(chevron);

    return row;
  }

  // The rows replace the content of `container`. `heading` shows only above at
  // least one row.
  function renderRows(container, views, heading) {
    container.textContent = "";
    if (heading && views.length > 0) {
      var title = document.createElement("h2");
      title.textContent = heading;
      container.appendChild(title);
    }
    views.forEach(function (view) {
      container.appendChild(approvalRow(view));
    });
  }

  function subtitleText(count, expiredCount, expiredShown) {
    var base =
      count === 0
        ? "No requests are waiting for your decision."
        : count === 1
          ? "1 request is waiting for your decision."
          : count + " requests are waiting for your decision.";
    if (expiredCount > 0) {
      return base + " " + expiredCount + (expiredShown ? " expired." : " expired and not shown.");
    }
    return base;
  }

  // Renders the inbox from its data island and polls `pollUrl` to keep it
  // current.
  //
  // When the list cannot be read, the page keeps what it showed and its status
  // says that the list cannot be read. A 404 means that the session
  // has ended, so the polling stops.
  //
  // A poll does not wait for the one before it, because a hanging request would
  // then stop the inbox. Answers can arrive out of order, so one is dropped
  // once a newer poll has brought an answer or an error. Dropping it as soon as
  // a newer poll is sent would freeze the inbox whenever answers take longer
  // than POLL_INTERVAL_MS.
  function startInbox(island, pollUrl) {
    var inbox = document.getElementById("inbox");
    var settled = document.getElementById("settled");
    var empty = document.getElementById("empty-state");
    var status = document.getElementById("status");
    var baseTitle = document.title;
    var ended = false;
    var newestSent = 0;
    // The number of the newest poll that has brought an answer or an error.
    var newestArrived = 0;

    function apply(data) {
      var count = data.pending.length;
      renderRows(inbox, data.pending);
      renderRows(settled, data.settled, SETTLED_HEADING);
      empty.hidden = count !== 0;
      document.title = count > 0 ? "(" + count + ") " + baseTitle : baseTitle;
      // Only the loopback server counts expired entries.
      status.textContent = subtitleText(count, data.expired_count || 0, island.include_expired);
    }

    function showUnavailable() {
      status.textContent = status.getAttribute("data-unavailable");
    }

    // Whether what poll `number` brought still counts; if so, it is the newest
    // arrival. Nothing counts after the session ended or after a newer poll
    // arrived. A poll arrives twice: with its answer and with its body.
    function arrives(number) {
      if (ended || number < newestArrived) {
        return false;
      }
      newestArrived = number;
      return true;
    }

    function poll() {
      newestSent += 1;
      var number = newestSent;
      fetch(pollUrl, { headers: { Accept: "application/json" } })
        .then(function (r) {
          if (!arrives(number)) {
            return undefined;
          }
          if (r.status === 200) {
            return r.json().then(function (data) {
              if (arrives(number)) {
                apply(data);
              }
            });
          }
          if (r.status === 404) {
            ended = true;
            clearInterval(timer);
            status.textContent = SESSION_ENDED;
            return undefined;
          }
          showUnavailable();
          return undefined;
        })
        .catch(function (e) {
          if (!arrives(number)) {
            return;
          }
          console.error("stellar-agent approval: inbox poll failed", e);
          showUnavailable();
        });
    }

    if (!island.unavailable) {
      apply(island);
    }
    var timer = setInterval(poll, POLL_INTERVAL_MS);
  }

  // Replaces the raw timestamps with readable text. The raw values stay in the
  // data attributes, so a timer can run this again.
  //
  // `data-expiry-form` is "remaining" for an entry that was pending and
  // consistent when the page was rendered, and "absolute" for any other. It
  // stays the same after the expiry.
  function refreshTimestamps() {
    var line = document.getElementById("expiry-line");
    if (!line) {
      return;
    }
    var created = Number(line.getAttribute("data-created-ms"));
    var expires = Number(line.getAttribute("data-expires-ms"));
    var createdEl = document.getElementById("created-text");
    if (createdEl && isFinite(created)) {
      createdEl.textContent = absoluteText(created);
    }
    var expiresEl = document.getElementById("expires-text");
    if (expiresEl && isFinite(expires)) {
      expiresEl.textContent =
        line.getAttribute("data-expiry-form") === "remaining" && expires > Date.now()
          ? remainingText(expires)
          : absoluteText(expires);
    }
  }

  var TIMESTAMP_REFRESH_MS = 1000;

  // A one-shot ceremony handles its own success message outside isFinal.
  var PRESENCE_VERIFIED = "presence_verified";
  var APPROVED_STATUSES = ["attested", "grant_active"];
  var FINAL_STATUSES = APPROVED_STATUSES.concat([
    "rejected", "already_resolved", "expired", "not_found", "revoked",
  ]);

  function isFinal(data) {
    return FINAL_STATUSES.indexOf(data.status) !== -1;
  }

  // What only an open request shows: the buttons of the standard page, of the
  // protected consent page and of /static/revoke.js, the notes, and the deadline.
  var OPEN_REQUEST_ELEMENTS = [
    "approve-btn", "reject-btn", "presence-approve", "presence-reject", "presence-cancel",
    "revoke-btn", "approve-note", "revoke-note", "expiry-line",
  ];

  // Whether the page has its final answer. All scripts of the page share it.
  var finished = false;

  // Ends the page after a final answer, a block or a canceled ceremony. The
  // buttons go, because nothing is left to decide. The caller shows the final
  // sentence, and no script writes another one after it.
  // The deadline goes too, and the time for the action stays only if status
  // names an approval, so a missing status removes both.
  function finish(status) {
    finished = true;
    var approved = status === PRESENCE_VERIFIED || APPROVED_STATUSES.indexOf(status) !== -1;
    var elements = approved ? OPEN_REQUEST_ELEMENTS : OPEN_REQUEST_ELEMENTS.concat("execution-minutes");
    elements.forEach(function (id) {
      var el = document.getElementById(id);
      if (el) {
        el.remove();
      }
    });
    // A block can end the page while a decision of the standard page waits. The
    // answer of that decision is dropped, so its progress text goes now.
    if (document.documentElement.getAttribute("data-state") === "busy") {
      document.getElementById("result").textContent = "";
      setPageState("ok");
    }
  }

  function isFinished() {
    return finished;
  }

  // Throws on a finished page. A handler calls it before it sends and after each
  // wait, so a late answer changes nothing. Its error handler then shows nothing
  // either, because isFinished() is true.
  function requireOpen() {
    if (finished) {
      throw new Error("This page has its final answer.");
    }
  }

  // Renders the answer to a decision that the server did not refuse. A rule
  // proposal also shows its attestation, which the operator gives to the agent.
  // The remote server answers `user_mismatch` without a message, so the page
  // shows that status itself.
  function renderResult(result, data) {
    result.textContent = "";
    result.className = "result";
    var line = document.createElement("p");
    line.textContent = data.message || "Status: " + data.status;
    result.appendChild(line);

    var blob = data.attestation;
    if (blob) {
      var note = document.createElement("p");
      note.textContent =
        "Give this attestation to your agent, which needs it to finish the request:";
      result.appendChild(note);

      var area = document.createElement("textarea");
      area.className = "output";
      area.readOnly = true;
      area.rows = 3;
      area.value = blob;
      result.appendChild(area);

      var copy = document.createElement("button");
      copy.className = "copy-btn";
      copy.type = "button";
      copy.textContent = "Copy attestation";
      copy.addEventListener("click", function () {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(blob).then(
            function () {
              copy.textContent = "Copied";
            },
            function () {
              area.select();
            }
          );
        } else {
          area.select();
        }
      });
      result.appendChild(copy);
    }
  }

  // The text for a decision whose answer is lost (see readReply). The wallet may
  // have recorded the decision, so the text does not call it refused.
  var NO_ANSWER =
    "No answer from the wallet, so the decision may be recorded. Reload this page to check.";

  // Resolves to { ok, status, data }. `data` is null for a refusal whose
  // complete body is not JSON. Rejects when the answer is lost: the connection
  // breaks inside the body, or a success has a body that is not JSON. A request
  // without any response is lost too, and its fetch rejects before this runs.
  function readReply(response) {
    return response
      .json()
      .catch(function (error) {
        // A SyntaxError is a complete body that is not JSON; any other error
        // is a broken connection.
        if (response.ok || error.name !== "SyntaxError") {
          throw error;
        }
        return null;
      })
      .then(function (data) {
        return { ok: response.ok, status: response.status, data: data };
      });
  }

  // Renders a refused decision in its own style, so the operator cannot read it
  // as a success. `fallback` stands in for a body without a code.
  function renderRefusal(result, data, fallback) {
    result.textContent = "";
    result.className = "result refused";
    var line = document.createElement("p");
    var detail = data && (data.error || data.status);
    line.textContent = detail
      ? "Not recorded: " + detail
      : "Not recorded: " + fallback;
    result.appendChild(line);
    if (data && typeof data.message === "string" && data.message) {
      var message = document.createElement("p");
      message.textContent = data.message;
      result.appendChild(message);
    }
  }

  // `state` is "ok", "error" or "busy"; the brand mark shows it.
  function setPageState(state) {
    document.documentElement.setAttribute("data-state", state);
  }

  // WebAuthn fields travel as unpadded base64url.
  function b64urlDecode(value) {
    return Uint8Array.from(atob(value.replace(/-/g, "+").replace(/_/g, "/")), function (c) {
      return c.charCodeAt(0);
    });
  }

  function b64urlEncode(value) {
    var text = "";
    new Uint8Array(value).forEach(function (byte) {
      text += String.fromCharCode(byte);
    });
    return btoa(text).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  return {
    b64urlDecode: b64urlDecode,
    b64urlEncode: b64urlEncode,
    readIsland: readIsland,
    renderRows: renderRows,
    subtitleText: subtitleText,
    startInbox: startInbox,
    refreshTimestamps: refreshTimestamps,
    TIMESTAMP_REFRESH_MS: TIMESTAMP_REFRESH_MS,
    renderResult: renderResult,
    renderRefusal: renderRefusal,
    PRESENCE_VERIFIED: PRESENCE_VERIFIED,
    isFinal: isFinal,
    finish: finish,
    isFinished: isFinished,
    requireOpen: requireOpen,
    NO_ANSWER: NO_ANSWER,
    readReply: readReply,
    setPageState: setPageState,
  };
})();

// The Node tests load this file as a module.
if (typeof module !== "undefined" && module.exports) {
  module.exports = stellarAgentApproval;
}
