// Approval rendering and the inbox page shared by the loopback and remote
// approval servers.
//
// Same-origin, no build step, no external dependency. Both approval servers
// serve THESE bytes at GET /static/app-shared.js: the loopback one from its own
// `web::APP_SHARED_JS`, the remote one from that same const via the
// `stellar-agent-approval-ui` dependency. There is one copy of this file, so
// the two surfaces cannot render an approval differently.
//
// Each page loads this file first and its server-specific glue second: a
// script element sourcing /static/app-shared.js, then one sourcing
// /static/app.js. Two same-origin script sources, which `script-src 'self'`
// permits; no inline script and no bundler.
//
// This file carries no literal closing script tag, in a comment or anywhere
// else. It is always served as its own resource, so one would be harmless
// there, but it would silently truncate any tool that inlines these bytes
// into a page.
//
// # The one global
//
// This file publishes exactly one name, `stellarAgentApproval`, because two
// separate <script> files cannot otherwise share a scope. Everything else stays
// inside the IIFE. The consuming glue reads the namespace once and never adds
// to it.
//
// # DOM discipline
//
// Every node is built with createElement and filled with textContent. Nothing
// here assigns innerHTML or inserts markup, so no server-supplied value can
// become an element regardless of what it contains.
//
// # What this file may and may not decide
//
// It composes readable summaries out of fields the server already rendered, and
// converts the two absolute timestamps into readable text. It never derives a
// value the operator consents to: the detail page's amount and destination are
// server-rendered, and a stroop count reaching this file is shifted as a digit
// string rather than divided, so no float rounding can move a displayed value.

var stellarAgentApproval = (function () {
  "use strict";

  var TEN_MINUTES_MS = 10 * 60 * 1000;
  // Decimal places of a Stellar amount: one unit is 10^7 stroops.
  var STROOP_DECIMALS = 7;
  // Escaped forms of two non-ASCII characters; the row separators below also
  // carry the middle dot as a literal character.
  var MIDDOT = "\u00B7";
  var CHEVRON = "\u203A";
  // The inbox re-fetch period in milliseconds.
  var POLL_INTERVAL_MS = 2000;
  // The heading above the entries that no longer wait for a decision.
  var SETTLED_HEADING = "Settled or expired";
  // What the inbox says once its session is over: only a new session lists the
  // approvals again.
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

  // ── Value formatting ───────────────────────────────────────────────────

  // Renders a stroop count in its 7-decimal denomination. The wire carries
  // stroops as a decimal string precisely so values above 2^53 survive; the
  // decimal point is inserted by shifting digits, never by dividing, so the
  // rendered value is exactly the value received. Returns null for anything
  // that is not a plain integer, so callers can fall back rather than print a
  // guess.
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

  // Returns null rather than a rendering when the amount is absent or is not a
  // plain integer: a headline reading "null stroops" would state an amount the
  // request does not carry, and the caller has a kind label to fall back on.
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

  // "today" / "yesterday" / "tomorrow" for the neighboring local days, and the
  // ISO date otherwise: a bare clock time is ambiguous across a day boundary.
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
    // A bare clock time is ambiguous once the expiry is not today, so the day
    // label comes along in that case.
    var date = new Date(unixMs);
    var day = dayLabel(date, new Date());
    var when = day === "today" ? clockText(date) : day + " " + clockText(date);
    return when + " (in " + longDuration(unixMs - Date.now()) + ")";
  }

  // ── Approval summaries ─────────────────────────────────────────────────

  var KIND_LABELS = {
    payment: "PAYMENT",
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

  // The two passkey kinds take the amber pill: their ceremony runs in the
  // browser bridge, so they are the kinds an inbox cannot approve. An
  // inconsistent entry takes it too: no surface can approve it.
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

  // The row's headline: what this request is, in one line. The fallback is for
  // a kind this build does not know.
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
        return "Inconsistent " + s.original_kind_name;
      case "rejected":
        return "Rejected " + s.original_kind_name;
      case "consumed":
        return "Spent " + s.original_kind_name;
      default:
        return String(view.kind_name || "Approval") + " request";
    }
  }

  // The row's identifying detail: toolset gates, clawback opt-ins and muxed
  // destinations wrap; other kinds truncate.
  function metaText(view) {
    var s = view.summary || {};
    switch (s.kind) {
      case "trustline":
        var limit = s.limit_stroops == null ? "unlimited"
          : s.limit_stroops === "0" ? "0 stroops (remove)"
          : s.limit_stroops + " stroops";
        return "limit " + limit + " for " + s.holder + " · memo " + memoText(s.memo);
      case "payment":
        return "to " + s.to + (s.dest_asset
          ? " · destination receives at least " + amountText(s.dest_amount_stroops, s.dest_asset) : "") +
          " · memo " + memoText(s.memo);
      case "claim":
        return "source " + s.source + " · fee " + s.fee_stroops +
          " stroops · sequence " + s.seq_num +
          " · asset and amount: not part of the signed claim transaction · memo " + memoText(s.memo);
      case "mpp_charge":
        // authority and target are separate bound fields (an HTTPS authority
        // and a path, or an MCP server and an operation name); concatenating
        // them would read as one value.
        return s.authority + " " + MIDDOT + " " + s.target + " " + MIDDOT + " " + s.currency;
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

  // ── Inbox ──────────────────────────────────────────────────────────────

  // The word a row shows in place of a deadline once no decision is open, or
  // null while the entry still waits for one.
  function settledWord(view, remaining) {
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
      // approve by. The detail page names none either.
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

  // Replaces the content of `container` with one row per view, below `heading`
  // when one is given and there are rows.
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

  // The line above the inbox rows: `count` requests wait for a decision, and
  // `expiredCount` have expired, which the page lists when `expiredShown`.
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

  // Renders the inbox from its data island, then re-fetches `pollUrl` every
  // POLL_INTERVAL_MS to keep the rows, the subtitle and the title badge current.
  //
  // A list that cannot be read is never shown as an empty one: the page keeps
  // what it last showed and says that the list cannot be read. When the island
  // itself is `unavailable`, that is the server's notice without any row. A 404
  // means that the session has ended, so the polling stops.
  //
  // A poll does not wait for the one before it, because a request that hangs
  // would then stop the inbox. Answers can therefore arrive out of order. What a
  // poll brings is dropped once something of a newer poll has arrived. It is not
  // dropped because a newer poll was sent: when every answer takes longer than
  // POLL_INTERVAL_MS, the inbox would then never change.
  function startInbox(island, pollUrl) {
    var inbox = document.getElementById("inbox");
    var settled = document.getElementById("settled");
    var empty = document.getElementById("empty-state");
    var status = document.getElementById("status");
    // The server's title, which names the wallet when it has a name.
    var baseTitle = document.title;
    var ended = false;
    // The number of the newest poll that was sent; the first one is 1.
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

    // Records that poll `number` has brought its answer, body or error, and returns
    // whether that counts: not after the end of the session, and not after
    // something of a newer poll.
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

  // ── Detail ─────────────────────────────────────────────────────────────

  // Replaces the server-rendered raw unix-millisecond values with readable
  // text. The raw values stay in the data- attributes, so this can re-run on a
  // timer without losing the source of truth.
  //
  // The server chooses the surrounding sentence and marks it with
  // `data-expiry-form`: "remaining" for a live request, "absolute" for one that
  // can no longer be approved. Execution window text is final server text.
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

  // How often a page re-runs refreshTimestamps, in milliseconds: once a
  // second.
  var TIMESTAMP_REFRESH_MS = 1000;

  // Renders a decision the server accepted: the server's message, or its status,
  // and the attestation of a rule proposal, which the operator gives to the
  // agent.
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

  // The text for a decision request whose answer is lost (see readReply). The
  // wallet may have recorded the decision, so no page calls it refused.
  var NO_ANSWER =
    "No answer from the wallet, so the decision may be recorded. Reload this page to check.";

  // Reads a fetched response as { ok, status, data }. `data` is null for a
  // refusal whose complete body is not JSON. Rejects when the answer is lost:
  // the connection breaks inside the body, with any status, or a success has a
  // body that is not JSON. A request that never gets a response is lost too;
  // its fetch rejects by itself.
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

  // Renders a decision the server REFUSED. A refusal is not a status to read
  // past: a rejected passkey assertion, a stale CSRF value, a page whose request
  // changed, or an entry that resolved elsewhere all mean nothing was signed,
  // and the panel has to say so in its own treatment rather than as a status
  // line. The server's fixed message, when it sends one, follows the code as
  // its own paragraph. `fallback` stands in for a body without a code.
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

  // The ceremony state the brand mark reads. "ok" / "error" / "busy".
  function setPageState(state) {
    document.documentElement.setAttribute("data-state", state);
  }

  // The bytes of an unpadded base64url string, and the unpadded base64url
  // string of a byte buffer: the form WebAuthn fields travel in.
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
    NO_ANSWER: NO_ANSWER,
    readReply: readReply,
    setPageState: setPageState,
  };
})();

// Node loads the same renderers that both browser inboxes ship.
if (typeof module !== "undefined" && module.exports) {
  module.exports = stellarAgentApproval;
}
