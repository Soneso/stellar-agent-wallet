import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import renderers from "./app_shared.js";
import {
  APPROVED_MESSAGE, BLOCKED_MESSAGE, FINAL_ANSWERS, LATE_ANSWERS, LOST_REPLIES, NO_ANSWER, b64url, bareReply, blockedReply, browser,
  deferred, jsonReply, lostAnswer, openElements, settle, until,
} from "./browser_harness.mjs";

for (const [lifetime, deadline] of [[86_400_000, "tomorrow 12:00 (in 1 day)"], [600_000, "12:10 (in 10 minutes)"]]) {
  test(`pending detail renders the approval deadline after ${lifetime} ms`, () => {
    const created = new Date(2026, 0, 2, 12, 0).getTime();
    const module = { exports: {} };
    const page = browser({
      elements: ["expiry-line", "created-text", "expires-text", "execution-minutes"],
      attributes: { "expiry-line": {
        "data-created-ms": String(created), "data-expires-ms": String(created + lifetime),
        "data-expiry-form": "remaining",
      } },
      globals: { module },
    });
    page.clock.now = created;
    // refreshTimestamps leaves the server-rendered execution text unchanged.
    const execution = "After approval, the action must run within 1 minute 40 seconds.";
    page.byId["execution-minutes"].textContent = execution;
    page.run("./app_shared.js");
    module.exports.refreshTimestamps();
    assert.equal(`Created ${page.byId["created-text"].textContent}. Approve by ${page.byId["expires-text"].textContent}.`,
      `Created today 12:00. Approve by ${deadline}.`);
    assert.equal(page.byId["execution-minutes"].textContent, execution);
  });
}

test("resolved detail keeps absolute timestamps", () => {
  const created = new Date(2026, 0, 2, 12, 0).getTime();
  const expires = created + 600_000;
  const module = { exports: {} };
  const page = browser({
    elements: ["expiry-line", "created-text", "expires-text"],
    attributes: { "expiry-line": {
      "data-created-ms": String(created), "data-expires-ms": String(expires), "data-expiry-form": "absolute",
    } },
    globals: { module },
  });
  page.clock.now = created;
  page.run("./app_shared.js");
  module.exports.refreshTimestamps();
  assert.equal(page.byId["created-text"].textContent, "today 12:00");
  assert.equal(page.byId["expires-text"].textContent, "today 12:10");
});

test("inbox requests say approve within", () => {
  const row = renderedRow({ expires_at_unix_ms: Date.now() + 600_000, summary: { kind: "payment" } });
  assert.equal(row.expiry, "approve within");
});

test("a settled row says how it settled, never approve within", () => {
  const open = { expires_at_unix_ms: Date.now() + 600_000 };
  for (const [view, word] of [
    [{ ...open, expired: true, summary: { kind: "payment" } }, "expired"],
    [{ expires_at_unix_ms: Date.now() - 1, summary: { kind: "payment" } }, "expired"],
    [{ ...open, attested: true, invalidated_reason: "policy_resigned", summary: { kind: "payment" } }, "rules changed"],
    [{ ...open, invalidated_reason: "enrolled_signer_mismatch", summary: { kind: "payment" } }, "signer changed"],
    [{ ...open, attested: true, summary: { kind: "payment" } }, "approved"],
    [{ ...open, summary: { kind: "rejected" } }, "rejected"],
    [{ ...open, summary: { kind: "consumed" } }, "spent"],
    [{ ...open, expired: true, attested: true, summary: { kind: "payment" } }, "expired"],
    [{ ...open, expired: true, summary: { kind: "rejected" } }, "expired"],
    [{ ...open, expired: true, summary: { kind: "consumed" } }, "expired"],
  ]) {
    assert.equal(renderedRow(view).expiry, word);
  }
});

test("a spent row names its kind, its outcome and its reference", () => {
  const row = renderedRow({ summary: {
    kind: "consumed", original_kind_text: "payment", outcome: "confirmed", tx_hash_redacted: "abcd" } });
  assert.equal(row.kind, "SPENT");
  assert.equal(row.headline, "Spent payment");
  assert.equal(row.meta, "outcome confirmed · reference abcd");
});

test("the subtitle says that expired entries are not shown only when they are not", () => {
  const waiting = "1 request is waiting for your decision.";
  assert.equal(renderers.subtitleText(1, 0, false), waiting);
  assert.equal(renderers.subtitleText(1, 2, false), waiting + " 2 expired and not shown.");
  assert.equal(renderers.subtitleText(1, 2, true), waiting + " 2 expired.");
});

// testdata/inbox_display.json is the inbox JSON that the Rust test
// `inbox_json_display_fixture` asserts: five trustline limits, then an
// inconsistent, a rejected and a spent entry of each kind.
const DISPLAYED = JSON.parse(readFileSync(new URL("./testdata/inbox_display.json", import.meta.url), "utf8"));
const LIMITS = [
  "unlimited",
  "0 stroops (removes the trustline)",
  "12.3456789 USDC (123456789 stroops)",
  "900719925.4740993 USDC (9007199254740993 stroops)",
  // The largest limit is the one without a bound.
  "unlimited",
];
const KIND_WORDS = [
  "payment", "x402 payment", "trustline", "claim", "charge", "toolset access", "clawback opt-in",
  "rule proposal", "passkey signature", "passkey registration", "LaterKind", "<b>\\u{202e}\\u{1b}[2K",
];

test("an inconsistent entry reads as one that cannot be approved", () => {
  const view = { kind_name: "PaymentSimulated", expires_at_unix_ms: Date.now() + 600_000, summary: {
    kind: "inconsistent", original_kind_text: "payment",
    reason: "the stored digest is not the digest of the stored envelope",
  }};
  const row = renderedRow(view);
  assert.equal(row.kind, "INCONSISTENT");
  assert.equal(row.headline, "Inconsistent payment");
  assert.equal(row.meta, "cannot be approved");
  assert.equal(row.expiry, undefined, "no deadline to approve by");
});

function renderedRow(view) {
  function element() {
    return { children: [], textContent: "", appendChild(child) { this.children.push(child); } };
  }
  globalThis.document = { createElement: element, createTextNode(text) {
    return { textContent: text, children: [] };
  }, getElementById() { return null; } };
  const container = element();
  renderers.renderRows(container, [view]);
  const row = container.children[0];
  const main = row.children[1];
  return { kind: row.children[0].textContent, headline: main.children[0].textContent,
    meta: main.children[1].textContent, metaClasses: main.children[1].className.split(" "),
    expiry: row.children[2].children[0] && row.children[2].children[0].textContent };
}

test("claim row renders signed fields and the ledger-value qualification", () => {
  const view = { summary: { kind: "claim", balance_id_strkey: "B123", source: "G123",
    fee_stroops: "100", seq_num: 42 } };
  const row = renderedRow(view);
  assert.equal(row.headline, "Claim balance B123");
  assert.equal(row.meta, "source G123 · fee 100 stroops · sequence 42 · asset and amount: not part of the signed claim transaction · memo none");
  assert.deepEqual(row.metaClasses, ["ap-meta"]);
});

test("x402 payment row shows its amount in base units", () => {
  const payee = "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5";
  const asset = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM";
  const row = renderedRow({ kind_name: "X402Payment", summary: {
    kind: "x402_payment", payee, amount: "2500000", asset, home_domain: null } });
  assert.equal(row.kind, "X402 PAYMENT");
  assert.equal(row.headline, "2500000 base units");
  assert.equal(row.meta, `to ${payee} · asset ${asset}`);
  assert.deepEqual(row.metaClasses, ["ap-meta", "x402-payment"]);
  assert.equal(resolved(row.metaClasses, "overflow"), "visible");
  assert.equal(resolved(row.metaClasses, "white-space"), "normal");
  assert.equal(resolved(row.metaClasses, "overflow-wrap"), "anywhere");
});

test("path payment row labels the ceiling and destination terms", () => {
  const view = { summary: { kind: "payment", to: "G123", amount_stroops: "10000000",
    asset: "XLM", dest_asset: "USD:G456", dest_amount_stroops: "20000000", memo: { kind: "none" } } };
  const row = renderedRow(view);
  assert.match(row.headline, /^maximum sent /);
  assert.match(row.headline, /1.*XLM/);
  assert.match(row.meta, /destination receives at least 2.*USD/);
  assert.match(row.meta, /to G123/);
});

test("toolset gate row names the version, the shasum prefix and the install identity", () => {
  const view = { kind_name: "ToolsetFirstInvokeGate", summary: {
    kind: "toolset_first_invoke_gate", toolset_name: "pay-toolset", package_version: "1.2.0",
    package_shasum_short: "0123456789ab", install_id: "fedcba9876543210fedcba9876543210",
    capability: "sign-payment", destination_redacted: "GAAAA...AAAAA",
    destination: "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF", asset: "XLM",
    amount_min_stroops: "1", amount_max_stroops: "10000000",
  }};
  const row = renderedRow(view);
  assert.equal(row.headline, "Toolset capability request");
  assert.equal(row.meta, "pay-toolset 1.2.0 · sha256 0123456789ab · " +
    "install fedcba9876543210fedcba9876543210 · requests sign-payment · " +
    "to GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF");
  assert.deepEqual(row.metaClasses, ["ap-meta", "toolset-gate"]);
});

// The inbox rules as the server serves them, from `INBOX_STYLE`, one per
// selector of a list.
function inboxRules() {
  const source = readFileSync(new URL("../templates.rs", import.meta.url), "utf8");
  const start = source.indexOf('pub const INBOX_STYLE: &str = r"') + 'pub const INBOX_STYLE: &str = r"'.length;
  const css = source.slice(start, source.indexOf('";', start));
  return [...css.matchAll(/([^{}]+)\{([^}]*)\}/g)].flatMap(([, selectors, body]) =>
    selectors.split(",").map((selector) => ({
      selector: selector.trim(),
      declarations: Object.fromEntries(body.split(";").map((d) => d.trim()).filter(Boolean)
        .map((d) => [d.slice(0, d.indexOf(":")).trim(), d.slice(d.indexOf(":") + 1).trim()])),
    })));
}

// The value of `property` for an element with `classes`, applying every
// single compound class rule that matches, by specificity and then order.
function resolved(classes, property) {
  const matching = inboxRules()
    .map((rule, order) => ({ ...rule, order, compound: rule.selector.split(".").filter(Boolean) }))
    .filter((rule) => /^(\.[\w-]+)+$/.test(rule.selector) &&
      rule.compound.every((name) => classes.includes(name)))
    .sort((a, b) => a.compound.length - b.compound.length || a.order - b.order);
  let value;
  for (const rule of matching) {
    if (property in rule.declarations) value = rule.declarations[property];
  }
  return value;
}

// Every child row of the rendered entry's main column.
function renderedMain(view) {
  function element() {
    return { children: [], textContent: "", appendChild(child) { this.children.push(child); } };
  }
  globalThis.document = { createElement: element, createTextNode(text) {
    return { textContent: text, children: [] };
  }, getElementById() { return null; } };
  const container = element();
  renderers.renderRows(container, [view]);
  return container.children[0].children[1].children.slice(1)
    .map((child) => ({ text: child.textContent, classes: child.className.split(" ") }));
}

const MUX_BASE = "GDK5LVOV2XK5LVOV2XK5LVOV2XK5LVOV2XK5LVOV2XK5LVOV2XK5LCRG";
const MUX_17 = "MDK5LVOV2XK5LVOV2XK5LVOV2XK5LVOV2XK5LVOV2XK5LVOV2XK5KAAAAAAAAAAACHBWG";

test("toolset inbox keeps the full muxed destination", () => {
  const rows = renderedMain({ kind_name: "ToolsetFirstInvokeGate", summary: {
    kind: "toolset_first_invoke_gate", toolset_name: "pay-toolset", package_version: "1.2.0",
    package_shasum_short: "0123456789ab", install_id: "fedcba9876543210fedcba9876543210",
    capability: "sign-payment", destination_redacted: "MDK5L...HBWG", destination: MUX_17,
    destination_base: MUX_BASE, asset: "XLM", amount_min_stroops: "1",
    amount_max_stroops: "10000000",
  }});
  assert.ok(rows[0].text.endsWith(" · to " + MUX_17), "the shared local/remote inbox shows the full M destination");
  assert.deepEqual(rows[1], { text: "base account " + MUX_BASE, classes: ["ap-meta", "muxed"] });
  for (const row of rows) {
    assert.equal(resolved(row.classes, "text-overflow"), "clip");
    assert.equal(resolved(row.classes, "white-space"), "normal");
  }
});

test("clawback opt-in inbox row shows the whole issuer", () => {
  const issuer = "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5";
  const rows = renderedMain({ kind_name: "TrustlineClawbackOptIn", summary: {
    kind: "trustline_clawback_opt_in", network: "stellar:testnet", code: "USDC", asset_issuer: issuer,
  }});
  assert.deepEqual(rows, [{ text: "USDC · " + issuer, classes: ["ap-meta", "clawback-opt-in"] }]);
  assert.equal(resolved(rows[0].classes, "overflow"), "visible");
  assert.equal(resolved(rows[0].classes, "white-space"), "normal");
  assert.equal(resolved(rows[0].classes, "overflow-wrap"), "anywhere");
});

const MUX_MAX = "MDK5LVOV2XK5LVOV2XK5LVOV2XK5LVOV2XK5LVOV2XK5LVOV2XK5L7777777777774ZMO";

function toolsetView(destination, destinationBase) {
  return { kind_name: "ToolsetFirstInvokeGate", summary: {
    kind: "toolset_first_invoke_gate", toolset_name: "pay-toolset", package_version: "1.2.0",
    package_shasum_short: "0123456789ab", install_id: "fedcba9876543210fedcba9876543210",
    capability: "sign-payment", destination_redacted: destination.slice(0, 5) + "..." +
      destination.slice(-5), destination, destination_base: destinationBase, asset: "XLM",
    amount_min_stroops: "1", amount_max_stroops: "10000000",
  }};
}

test("toolset_consent_shows_the_complete_destination", () => {
  const plain = renderedMain(toolsetView(MUX_BASE, null));
  assert.equal(plain.length, 1, "a G destination has no base row");
  assert.ok(plain[0].text.endsWith(" · to " + MUX_BASE), plain[0].text);
  assert.ok(!plain[0].text.includes("GDK5L..."), plain[0].text);
  const muxed = renderedMain(toolsetView(MUX_MAX, MUX_BASE));
  assert.ok(muxed[0].text.endsWith(" · to " + MUX_MAX), muxed[0].text);
  assert.deepEqual(muxed[1], { text: "base account " + MUX_BASE, classes: ["ap-meta", "muxed"] });
});

test("payment_consent_shows_the_complete_destination", () => {
  const rows = renderedMain({ summary: { kind: "payment", to: MUX_MAX, to_base: MUX_BASE,
    amount_stroops: "10000000", asset: "XLM", memo: { kind: "none" } } });
  assert.equal(rows[0].text, "to " + MUX_MAX + " · memo none");
  assert.deepEqual(rows[1], { text: "base account " + MUX_BASE, classes: ["ap-meta", "muxed"] });
});

test("malformed_consent_terms_render_escaped", () => {
  const hostile = "<b>é‮\u0007</b>";
  const rows = renderedMain(toolsetView(hostile, null));
  assert.ok(rows[0].text.endsWith(" · to " + hostile), "the text is a text node, never markup");
  assert.ok(rows.every((row) => row.classes.every((name) => !name.includes("<"))));
});

test("payment inbox does not clip a muxed address", () => {
  const rows = renderedMain({ summary: { kind: "payment", to: MUX_17, to_base: MUX_BASE,
    amount_stroops: "10000000", asset: "XLM", memo: { kind: "none" } } });
  assert.equal(rows[0].text, "to " + MUX_17 + " · memo none");
  assert.deepEqual(rows[1], { text: "base account " + MUX_BASE, classes: ["ap-meta", "muxed"] });
  for (const row of rows) {
    assert.equal(resolved(row.classes, "text-overflow"), "clip",
      "the M payment inbox row does not use the clipping rule");
    assert.equal(resolved(row.classes, "white-space"), "normal");
  }
  // A G payment row keeps its single clipped line.
  const plain = renderedMain({ summary: { kind: "payment", to: MUX_BASE,
    amount_stroops: "10000000", asset: "XLM", memo: { kind: "none" } } });
  assert.deepEqual(plain, [{ text: "to " + MUX_BASE + " · memo none", classes: ["ap-meta"] }]);
  assert.equal(resolved(plain[0].classes, "text-overflow"), "ellipsis");
});

// testdata/inbox_bidi.json is the inbox JSON the Rust test
// `inbox_json_bidi_fixture` asserts as parsed JSON, so this test renders
// exactly what the server emits.
test("Rust inbox JSON escapes bidi rule names and memos before DOM rendering", () => {
  const views = JSON.parse(readFileSync(new URL("./testdata/inbox_bidi.json", import.meta.url), "utf8"));
  assert.equal(views[0].summary.summary_line, "café\\u{202e}rule");
  assert.equal(views[0].summary.definition.name, "café\\u{202e}rule");
  assert.equal(views[1].summary.memo.value, "memo\\u{202e}");
  assert.ok(!JSON.stringify(views).includes("\u202e"));
  assert.equal(renderedRow(views[0]).headline, "café\\u{202e}rule");
  assert.match(renderedRow(views[1]).meta, /memo text "memo\\u\{202e\}"/);
});

test("memo types remain distinct through JSON and DOM rendering", () => {
  const meta = memo => renderedRow({summary: {kind: "payment", to: "G123",
    amount_stroops: "1", asset: "XLM", memo}}).meta;
  assert.match(meta({kind: "text", value: "id 7"}), /memo text "id 7"/);
  assert.match(meta({kind: "id", value: "7"}), /memo id 7$/);
  assert.match(meta({kind: "none"}), /memo none$/);
  assert.match(meta({kind: "text", value: "(none)"}), /memo text "\(none\)"$/);
  assert.match(meta({kind: "id", value: "18446744073709551615"}), /18446744073709551615$/);
  for (const kind of ["hash", "return"]) {
    assert.ok(meta({kind, value: Array(32).fill(171)}).endsWith(kind + " " + "ab".repeat(32)));
  }
});

// ── Session proof: the bootstrap page, the inbox, and the enrollment page ──
//
// The enrollment cases share the confirmation-code vector of the Rust test
// `confirmation_code_vectors_match_browser`: challenge 0x00..0x1f, credential
// ID sixteen 0xa5 bytes, key 0x04 followed by 0x01..0x40.
//
// Each browser script runs in a fresh VM context with a minimal DOM, a
// recorded sessionStorage, a recorded fetch, and a manual clock, so the tests
// observe exactly what the script stores, requests, and navigates to.

const INBOX_PROOF_KEY = "stellar-agent-approval-session-proof";
const ENROLL_PROOF_KEY = "stellar-agent-operator-enroll-session-proof";
const PROOF = "ab".repeat(32);

const VECTOR_CHALLENGE = Uint8Array.from({ length: 32 }, (_, i) => i);
const VECTOR_ID = new Uint8Array(16).fill(0xa5);
const VECTOR_KEY = Uint8Array.from({ length: 65 }, (_, i) => (i === 0 ? 4 : i));
const VECTOR_CODE = "305b-4244-62ef-fd53";
const CLIENT_DATA = new TextEncoder().encode('{"type":"webauthn.create"}');
const ATTESTATION_OBJECT = Uint8Array.from([0xa3, 0x01, 0x02]);

// The credential a ceremony creates: `id` and `key` default to the vector.
function makeCredential({ id = VECTOR_ID, key = VECTOR_KEY } = {}) {
  const spki = new Uint8Array(26 + key.length);
  spki.fill(0x30, 0, 26);
  spki.set(key, 26);
  return {
    rawId: id.slice().buffer,
    response: {
      getPublicKey: () => spki.buffer,
      clientDataJSON: CLIENT_DATA.slice().buffer,
      attestationObject: ATTESTATION_OBJECT.slice().buffer,
    },
  };
}

function defaultCredential() {
  return makeCredential();
}

// A server that issues `challenge` and answers the credential POST with
// `credentialStatus` and `credentialBody`.
function server({ challenge = VECTOR_CHALLENGE, credentialStatus = 200, credentialBody = { status: "awaiting_confirmation" } } = {}) {
  return (url) => {
    if (url === "/enroll/challenge") {
      return jsonReply(200, {
        challenge: b64url(challenge),
        rp_id: "localhost",
        alg: -7,
        user_verification: "required",
        resident_key: "required",
        attestation: "none",
        timeout_ms: 300000,
      });
    }
    return jsonReply(credentialStatus, credentialBody);
  };
}

test("bootstrap script stores the proof, clears it from the page, then navigates", () => {
  const page = browser({
    islands: { "session-bootstrap-data": { proof: PROOF, storageKey: INBOX_PROOF_KEY, next: "/inbox" } },
    elements: ["bootstrap-status"],
  });
  page.run("./session_bootstrap.js");
  assert.equal(page.stored.get(INBOX_PROOF_KEY), PROOF);
  assert.deepEqual(page.log, [["setItem", INBOX_PROOF_KEY], ["replace", "/inbox"]]);
  assert.equal(page.byId["session-bootstrap-data"].textContent, "");
});

for (const [label, options] of [
  ["throws", { storageThrows: true }],
  ["does not keep the value", { readBackDiffers: true }],
]) {
  test(`bootstrap script does not navigate when storage ${label}`, () => {
    const page = browser({
      islands: { "session-bootstrap-data": { proof: PROOF, storageKey: INBOX_PROOF_KEY, next: "/inbox" } },
      elements: ["bootstrap-status"],
      ...options,
    });
    page.run("./session_bootstrap.js");
    assert.ok(!page.log.some(([kind]) => kind === "replace"));
    assert.match(page.byId["bootstrap-status"].textContent, /did not let the wallet keep its session/);
    assert.equal(page.byId["session-bootstrap-data"].textContent, "");
  });
}

for (const next of ["https://example.invalid/", "//example.invalid", "/approval/x", ""]) {
  test(`bootstrap script refuses the landing path ${JSON.stringify(next)}`, () => {
    const page = browser({
      islands: { "session-bootstrap-data": { proof: PROOF, storageKey: INBOX_PROOF_KEY, next } },
      elements: ["bootstrap-status"],
    });
    page.run("./session_bootstrap.js");
    assert.deepEqual(page.log, []);
  });
}

// testdata/bootstrap_islands.json lists the (storageKey, next) pair of every
// island a server renders on its bootstrap page; the Rust test
// `every_bootstrap_island_matches_the_shared_list` renders each through the
// production renderers and compares it with the same list, so a change on
// either side fails a test.
const ISLANDS = JSON.parse(readFileSync(new URL("./testdata/bootstrap_islands.json", import.meta.url), "utf8"));
const CONSENT_PROOF_KEY = "stellar-agent-mainnet-presence-session-proof";
const NONCE_PATH = "/approval/" + "A".repeat(22);

function bootstrapLog(storageKey, next) {
  const page = browser({
    islands: { "session-bootstrap-data": { proof: PROOF, storageKey, next } },
    elements: ["bootstrap-status"],
  });
  page.run("./session_bootstrap.js");
  return page;
}

test("the shared list names the four server-rendered bootstrap islands", () => {
  assert.deepEqual(ISLANDS.map(({ purpose }) => purpose), ["inbox", "operator_enroll", "mainnet_approval_enroll", "mainnet_presence"]);
});

for (const { purpose, storageKey, next } of ISLANDS) {
  test(`bootstrap script lands the ${purpose} island on ${next}`, () => {
    const page = bootstrapLog(storageKey, next);
    assert.equal(page.stored.get(storageKey), PROOF);
    assert.deepEqual(page.log, [["setItem", storageKey], ["replace", next]]);
  });
}

test("bootstrap script lands the mainnet consent key on a 22-character nonce path", () => {
  const page = bootstrapLog(CONSENT_PROOF_KEY, NONCE_PATH);
  assert.deepEqual(page.log, [["setItem", CONSENT_PROOF_KEY], ["replace", NONCE_PATH]]);
});

for (const [storageKey, next] of [
  [CONSENT_PROOF_KEY, "/inbox"],
  [CONSENT_PROOF_KEY, "/enroll"],
  [CONSENT_PROOF_KEY, "/approval/" + "A".repeat(21)],
  [CONSENT_PROOF_KEY, "/approval/" + "A".repeat(23)],
  [CONSENT_PROOF_KEY, "/approval/x"],
  [CONSENT_PROOF_KEY, "/approval/" + "A".repeat(21) + "="],
  [CONSENT_PROOF_KEY, "/approval/" + "A".repeat(22) + "/challenge"],
  [CONSENT_PROOF_KEY, "//approval/" + "A".repeat(22)],
  [INBOX_PROOF_KEY, NONCE_PATH],
  [INBOX_PROOF_KEY, "/enroll"],
  [ENROLL_PROOF_KEY, "/inbox"],
  [ENROLL_PROOF_KEY, NONCE_PATH],
  ["stellar-agent-unknown-session-proof", "/inbox"],
]) {
  test(`bootstrap script refuses ${next} under ${storageKey}`, () => {
    const page = bootstrapLog(storageKey, next);
    assert.deepEqual(page.log, []);
    assert.match(page.byId["bootstrap-status"].textContent, /could not be opened/);
  });
}

function detailPage(storage) {
  const page = browser({
    islands: {
      "approval-data": { nonce: "NONCE", csrf: "c".repeat(64), activity_csrf: "d".repeat(64), approvable: true },
    },
    elements: ["approve-btn", "reject-btn", "result"],
    storage,
  });
  page.run("./app_shared.js");
  page.run("./app.js");
  return page;
}

test("both detail pages refresh their timestamps once a second", () => {
  for (const page of [detailPage({}), remoteDetailPage()]) {
    assert.deepEqual(page.intervals.map(({ callback, ms }) => [callback.name, ms]), [["refreshTimestamps", 1000]]);
  }
});

for (const action of ["approve", "reject"]) {
  test(`${action} carries the session proof and the CSRF value`, () => {
    const page = detailPage({ [INBOX_PROOF_KEY]: PROOF });
    page.byId[`${action}-btn`].listeners.click[0]();
    assert.equal(page.fetches.length, 1);
    const { url, init } = page.fetches[0];
    assert.equal(url, `/approval/NONCE/${action}`);
    assert.equal(init.method, "POST");
    assert.equal(init.headers["X-Session-Proof"], PROOF);
    assert.equal(init.headers["X-Stellar-Approval-CSRF"], "c".repeat(64));
  });

  test(`${action} without a stored proof sends nothing and says why`, () => {
    const page = detailPage({});
    page.byId[`${action}-btn`].listeners.click[0]();
    assert.equal(page.fetches.length, 0);
    assert.match(page.byId.result.textContent, /no wallet session/);
    assert.equal(page.byId.result.className, "result refused");
  });
}

const LIST_NOTICE = "The list cannot be read right now. This page tries again.";
const WAITING = { approval_nonce: "W", expires_at_unix_ms: 2_000_000, summary: { kind: "payment" } };
const REJECTED = { approval_nonce: "R", expires_at_unix_ms: 2_000_000, summary: { kind: "rejected" } };

// The inbox page of one server. An `unavailable` island comes with the hidden
// empty state and the notice in the status line that the server renders.
// `answers` holds the reply of each poll in turn.
function inboxPage(script, island, answers = []) {
  const page = browser({
    islands: { "pending-data": { pending: [], settled: [], ...island } },
    attributes: { status: { "data-unavailable": LIST_NOTICE } },
    elements: ["inbox", "settled", "empty-state"],
    title: "treasury approvals",
    reply: () => answers.shift()(),
    globals: { console: { error() {} } },
  });
  for (const id of ["inbox", "settled"]) {
    // As in a browser, assigning the text removes the children.
    Object.defineProperty(page.byId[id], "textContent", { set() { this.children.length = 0; } });
  }
  page.byId.status.textContent = island.unavailable ? LIST_NOTICE : "";
  page.byId["empty-state"].hidden = island.unavailable === true;
  page.run("./app_shared.js");
  page.run(script);
  return page;
}

// Runs one poll and waits until its reply is handled.
async function poll(page) {
  page.intervals[0].callback();
  await new Promise((resolve) => setImmediate(resolve));
}

const rows = (page, id) => page.byId[id].children.filter(({ name }) => name === "a").map(({ href }) => href);

for (const [server, script, url] of [
  ["loopback", "./app.js", "/pending.json?include_expired=0"],
  ["remote", "../../../stellar-agent-approval-remote/src/web/app.js", "/pending.json"],
]) {
  test(`the ${server} inbox keeps the agent reference on its own row across polls`, async () => {
    const id = '</script><b>"approved"</b>';
    const page = inboxPage(script, { pending: [{ ...WAITING, agent_reference: id }] }, [
      () => jsonReply(200, { pending: [WAITING], settled: [] }),
      () => jsonReply(200, { pending: [{ ...WAITING, agent_reference: "second" }], settled: [] }),
    ]);
    const main = () => page.byId.inbox.children[0].children[1].children;
    assert.equal(main().length, 3);
    const reference = main()[2];
    assert.equal(reference.textContent, 'Reference from the agent: "</script><b>\\"approved\\"</b>"');
    assert.equal(reference.className, "ap-meta agent-reference");
    assert.equal(resolved(reference.className.split(" "), "overflow-wrap"), "anywhere");
    assert.deepEqual(rows(page, "inbox"), ["/approval/W"]);
    await poll(page);
    assert.equal(main().length, 2);
    await poll(page);
    assert.equal(main()[2].textContent, 'Reference from the agent: "second"');
  });

  test(`the ${server} inbox counts in its title and keeps the name of the wallet`, async () => {
    const page = inboxPage(script, { pending: [WAITING, WAITING] }, [
      () => jsonReply(200, { pending: [WAITING], settled: [] }),
      () => jsonReply(200, { pending: [], settled: [] }),
    ]);
    assert.equal(page.document.title, "(2) treasury approvals");
    await poll(page);
    assert.equal(page.document.title, "(1) treasury approvals");
    await poll(page);
    assert.equal(page.document.title, "treasury approvals");
    assert.deepEqual(page.fetches.map((request) => request.url), [url, url]);
  });

  test(`the ${server} inbox shows limits and closed kinds in words, at first and after a poll`, async () => {
    const page = inboxPage(script, { pending: DISPLAYED }, [
      () => jsonReply(200, { pending: [], settled: [] }),
      () => jsonReply(200, { pending: DISPLAYED, settled: [] }),
    ]);
    const shown = () => page.byId.inbox.children;
    const assertShown = () => {
      const texts = shown().map((row) => row.children[1].children);
      assert.equal(texts.length, DISPLAYED.length);
      assert.deepEqual(shown().map((row) => row.children[0].textContent),
        [...LIMITS.map(() => "TRUSTLINE"), ...KIND_WORDS.flatMap(() => ["INCONSISTENT", "REJECTED", "SPENT"])]);
      LIMITS.forEach((limit, index) => {
        const { holder, asset_issuer: issuer } = DISPLAYED[index].summary;
        assert.equal(texts[index][0].textContent, `Trustline USDC:${issuer}`);
        assert.equal(texts[index][1].textContent, `limit ${limit} for ${holder} · memo none`);
      });
      assert.deepEqual(texts.slice(LIMITS.length).map(([headline]) => headline.textContent),
        KIND_WORDS.flatMap((word) => ["Inconsistent", "Rejected", "Spent"].map((state) => `${state} ${word}`)));
    };
    assertShown();
    await poll(page);
    assert.deepEqual(shown(), []);
    await poll(page);
    assertShown();
  });

  test(`the ${server} inbox lists settled entries below their heading and the empty state`, async () => {
    const page = inboxPage(script, { settled: [REJECTED] }, [() => jsonReply(200, { pending: [WAITING], settled: [] })]);
    assert.equal(page.byId["empty-state"].hidden, false);
    assert.deepEqual(rows(page, "inbox"), []);
    assert.deepEqual(rows(page, "settled"), ["/approval/R"]);
    assert.equal(page.byId.settled.children[0].name, "h2");
    assert.equal(page.byId.settled.children[0].textContent, "Settled or expired");
    await poll(page);
    assert.equal(page.byId["empty-state"].hidden, true);
    assert.deepEqual(rows(page, "inbox"), ["/approval/W"]);
    assert.deepEqual(page.byId.settled.children, []);
  });

  test(`the ${server} inbox never shows an unreadable list as empty`, async () => {
    const page = inboxPage(script, { unavailable: true }, [
      () => jsonReply(503, {}),
      () => jsonReply(200, { pending: [], settled: [] }),
    ]);
    for (const step of [() => {}, poll]) {
      await step(page);
      assert.equal(page.byId["empty-state"].hidden, true);
      assert.equal(page.byId.status.textContent, LIST_NOTICE);
    }
    await poll(page);
    assert.equal(page.byId["empty-state"].hidden, false);
    assert.equal(page.byId.status.textContent, "No requests are waiting for your decision.");
  });

  test(`the ${server} inbox keeps its rows through failed polls and stops at the end of the session`, async () => {
    let answerLate;
    let readLate;
    const page = inboxPage(script, { pending: [WAITING], settled: [REJECTED] }, [
      () => jsonReply(503, {}),
      () => Promise.reject(new TypeError("Failed to fetch")),
      () => new Promise((resolve) => { answerLate = resolve; }),
      () => Promise.resolve({ status: 200, json: () => new Promise((resolve) => { readLate = resolve; }) }),
      () => jsonReply(404, {}),
    ]);
    const kept = () => {
      assert.deepEqual(rows(page, "inbox"), ["/approval/W"]);
      assert.deepEqual(rows(page, "settled"), ["/approval/R"]);
      assert.equal(page.byId["empty-state"].hidden, true);
    };
    for (let failure = 0; failure < 2; failure++) {
      page.byId.status.textContent = "";
      await poll(page);
      assert.equal(page.byId.status.textContent, LIST_NOTICE);
      assert.deepEqual(page.cleared, []);
      kept();
    }
    for (let request = 0; request < 3; request++) {
      await poll(page);
    }
    const ended = "This session has ended. Open the approvals again.";
    assert.equal(page.byId.status.textContent, ended);
    assert.deepEqual(page.cleared, [1]);
    answerLate(await jsonReply(503, {}));
    readLate({ pending: [], settled: [] });
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(page.byId.status.textContent, ended, "a late reply changes nothing");
    kept();
  });

  const listed = () => jsonReply(200, { pending: [WAITING], settled: [] });
  const oneWaits = "1 request is waiting for your decision.";
  const nothing = { pending: [], settled: [] };
  for (const [late, answerOld, newer, answerNew, text] of [
    ["empty list", ({ answer }) => answer(jsonReply(200, nothing)), "a list", listed, oneWaits],
    ["empty list", ({ answer }) => answer(jsonReply(200, nothing)), "a 503", () => jsonReply(503, {}), LIST_NOTICE],
    ["404", ({ answer }) => answer(jsonReply(404, {})), "a list", listed, oneWaits],
    ["failure", ({ fail }) => fail(new TypeError("Failed to fetch")), "a list", listed, oneWaits],
  ]) {
    test(`the ${server} inbox drops the ${late} of an older poll after ${newer}`, async () => {
      let old;
      const page = inboxPage(script, { pending: [WAITING] }, [
        () => new Promise((answer, fail) => { old = { answer, fail }; }),
        answerNew,
      ]);
      await poll(page);
      await poll(page);
      answerOld(old);
      await new Promise((resolve) => setImmediate(resolve));
      assert.deepEqual(rows(page, "inbox"), ["/approval/W"]);
      assert.equal(page.byId["empty-state"].hidden, true);
      assert.equal(page.document.title, "(1) treasury approvals");
      assert.equal(page.byId.status.textContent, text);
      assert.deepEqual(page.cleared, [], "the inbox stays live");
    });
  }

  test(`the ${server} inbox drops a list whose body arrives after a newer answer`, async () => {
    let readOld;
    const page = inboxPage(script, {}, [
      () => Promise.resolve({ status: 200, json: () => new Promise((resolve) => { readOld = resolve; }) }),
      listed,
    ]);
    await poll(page);
    await poll(page);
    readOld(nothing);
    await new Promise((resolve) => setImmediate(resolve));
    assert.deepEqual(rows(page, "inbox"), ["/approval/W"]);
    assert.equal(page.byId.status.textContent, oneWaits);
  });

  test(`the ${server} inbox shows each list although the next poll is always sent before it arrives`, async () => {
    const open = [];
    const page = inboxPage(script, {}, Array(4).fill(() => new Promise((answer) => { open.push(answer); })));
    await poll(page);
    for (const count of [1, 2, 3]) {
      await poll(page);
      open.shift()(jsonReply(200, { pending: Array(count).fill(WAITING), settled: [] }));
      await new Promise((resolve) => setImmediate(resolve));
      assert.equal(rows(page, "inbox").length, count);
      assert.equal(page.document.title, `(${count}) treasury approvals`);
    }
  });

  test(`the ${server} inbox stays ended when a newer poll brings a list after the 404`, async () => {
    const open = [];
    const page = inboxPage(script, {}, Array(2).fill(() => new Promise((answer) => { open.push(answer); })));
    await poll(page);
    await poll(page);
    for (const answer of [jsonReply(404, {}), listed()]) {
      open.shift()(answer);
      await new Promise((resolve) => setImmediate(resolve));
      assert.equal(page.byId.status.textContent, "This session has ended. Open the approvals again.");
      assert.deepEqual(rows(page, "inbox"), []);
      assert.deepEqual(page.cleared, [1]);
    }
  });
}

test("background polling never sends activity; trusted interaction does, once a minute", () => {
  const page = browser({
    islands: {
      "pending-data": {
        pending: [], settled: [], expired_count: 0, include_expired: false, activity_csrf: "d".repeat(64),
      },
    },
    elements: ["inbox", "settled", "status", "empty-state"],
    storage: { [INBOX_PROOF_KEY]: PROOF },
  });
  page.run("./app_shared.js");
  page.run("./app.js");
  assert.equal(page.intervals.length, 1);
  for (let i = 0; i < 600; i++) {
    page.clock.now += 2000;
    page.intervals[0].callback();
  }
  assert.equal(page.fetches.length, 600);
  assert.ok(page.fetches.every(({ url, init }) => url.startsWith("/pending.json") && !init.method));

  page.dispatch("pointerdown", false);
  page.dispatch("keydown", false);
  assert.equal(page.fetches.length, 600, "synthetic events send nothing");

  page.dispatch("pointerdown", true);
  const activity = page.fetches.slice(600);
  assert.equal(activity.length, 1);
  assert.equal(activity[0].url, "/session/activity");
  assert.equal(activity[0].init.method, "POST");
  assert.equal(activity[0].init.keepalive, true);
  assert.equal(activity[0].init.headers["X-Session-Proof"], PROOF);
  assert.equal(activity[0].init.headers["X-Stellar-Approval-CSRF"], "d".repeat(64));

  page.clock.now += 59_999;
  page.dispatch("keydown", true);
  assert.equal(page.fetches.length, 601, "throttled within the minute");
  page.clock.now += 1;
  page.dispatch("wheel", true);
  assert.equal(page.fetches.length, 602);
});

for (const [includeExpired, settledRows, status] of [
  [false, [], "1 request is waiting for your decision. 2 expired and not shown."],
  [true, ["/approval/N", "/approval/N"], "1 request is waiting for your decision. 2 expired."],
]) {
  test(`the inbox counts no expired request as waiting; expired ones listed: ${includeExpired}`, () => {
    const view = (expired) => ({ approval_nonce: "N", expired, expires_at_unix_ms: 2_000_000, summary: { kind: "payment" } });
    const page = browser({
      islands: { "pending-data": {
        pending: [view(false)], settled: includeExpired ? [view(true), view(true)] : [],
        expired_count: 2, include_expired: includeExpired,
      } },
      elements: ["inbox", "settled", "status", "empty-state"],
    });
    page.run("./app_shared.js");
    page.run("./app.js");
    assert.deepEqual(rows(page, "inbox"), ["/approval/N"]);
    assert.deepEqual(rows(page, "settled"), settledRows);
    assert.equal(page.byId.status.textContent, status);
    assert.match(page.document.title, /^\(1\) /);
    page.intervals[0].callback();
    assert.equal(page.fetches[0].url, `/pending.json?include_expired=${includeExpired ? 1 : 0}`);
  });
}

test("the activity throttle spans page loads in the same tab", () => {
  const storage = { [INBOX_PROOF_KEY]: PROOF };
  const first = detailPage(storage);
  first.dispatch("pointerdown", true);
  assert.equal(first.fetches.length, 1);
  const lastSent = first.stored.get("stellar-agent-approval-session-activity-at");
  const second = detailPage({ [INBOX_PROOF_KEY]: PROOF, "stellar-agent-approval-session-activity-at": lastSent });
  second.clock.now = first.clock.now + 30_000;
  second.dispatch("pointerdown", true);
  assert.equal(second.fetches.length, 0);
});

test("a page without a proof sends no activity", () => {
  const page = detailPage({});
  page.dispatch("pointerdown", true);
  assert.equal(page.fetches.length, 0);
});

const PRESENCE_ENROLL_PROOF_KEY = "stellar-agent-mainnet-approval-enroll-session-proof";
const CODE_SCRIPT = "../operator_enroll/web/operator-enroll-code.js";

function proofPage(island) {
  return `<!DOCTYPE html><html><body><p id="bootstrap-status">Opening</p>` +
    `<script type="application/json" id="session-bootstrap-data">${JSON.stringify(island)}</script>` +
    `<script src="/static/session-bootstrap.js"></script><script>throw new Error("never run");</script></body></html>`;
}

function codePage(reply) {
  const page = browser({ elements: ["code-input", "code-btn", "status"], reply });
  page.run(CODE_SCRIPT);
  return page;
}

test("the code form posts the code, stores the proof of the reply and opens /enroll", async () => {
  const page = codePage(() => Promise.resolve({
    ok: true,
    status: 200,
    text: () => Promise.resolve(proofPage({ proof: PROOF, storageKey: PRESENCE_ENROLL_PROOF_KEY, next: "/enroll" })),
  }));
  page.byId["code-input"].value = " 1234 5678 ";
  page.byId["code-btn"].listeners.click[0]();
  await until(() => page.log.some(([kind]) => kind === "replace"), "the navigation to /enroll");
  assert.equal(page.fetches.length, 1);
  const [post] = page.fetches;
  assert.equal(post.url, "/enroll/code");
  assert.equal(post.init.method, "POST");
  assert.equal(post.init.headers["content-type"], "application/json");
  assert.deepEqual(JSON.parse(post.init.body), { code: "12345678" });
  assert.equal(page.stored.get(PRESENCE_ENROLL_PROOF_KEY), PROOF);
  assert.deepEqual(page.log, [["setItem", PRESENCE_ENROLL_PROOF_KEY], ["replace", "/enroll"]]);
});

for (const [name, island] of [
  ["another storage key", { proof: PROOF, storageKey: ENROLL_PROOF_KEY, next: "/enroll" }],
  ["another landing", { proof: PROOF, storageKey: PRESENCE_ENROLL_PROOF_KEY, next: "/inbox" }],
  ["no proof", { storageKey: PRESENCE_ENROLL_PROOF_KEY, next: "/enroll" }],
]) {
  test(`the code form stores nothing and stays for ${name}`, async () => {
    const page = codePage(() => Promise.resolve({ ok: true, status: 200, text: () => Promise.resolve(proofPage(island)) }));
    page.byId["code-input"].value = "12345678";
    page.byId["code-btn"].listeners.click[0]();
    await until(() => /did not keep/.test(page.byId.status.textContent), "the storage refusal");
    assert.equal(page.stored.size, 0);
    assert.deepEqual(page.log, []);
  });
}

test("a refused code shows the refusal, stores nothing and does not navigate", async () => {
  const page = codePage(() => jsonReply(403, { error: "code_exhausted" }));
  page.byId["code-input"].value = "12345678";
  page.byId["code-btn"].listeners.click[0]();
  await until(() => /attempt limit/.test(page.byId.status.textContent), "the exhaustion message");
  assert.equal(page.byId["code-btn"].disabled, true);
  assert.equal(page.stored.size, 0);
  assert.deepEqual(page.log, []);
  page.byId["code-input"].value = "1234";
  const before = page.fetches.length;
  page.byId["code-btn"].listeners.click[0]();
  assert.equal(page.fetches.length, before, "a malformed code sends nothing");
});

test("the code script runs under the unchanged CSP: no inline code, eval or HTML injection", () => {
  const body = readFileSync(new URL(CODE_SCRIPT, import.meta.url), "utf8");
  for (const forbidden of ["innerHTML", "outerHTML", "eval(", "new Function", "document.write", "<form", "action="]) {
    assert.ok(!body.includes(forbidden), forbidden);
  }
  assert.ok(body.includes('fetch("/enroll/code"'));
});

function enrollPage(storage, options = {}) {
  const page = browser({
    islands: { "enroll-data": { csrfToken: "e".repeat(64), rpId: "localhost" } },
    attributes: { "enroll-data": { "data-purpose": "remote-operator" } },
    elements: ["label-input", "enroll-btn", "status", "confirmation-code"],
    storage,
    credential: defaultCredential,
    ...options,
  });
  page.byId["label-input"].value = "laptop";
  page.run("../operator_enroll/web/operator-enroll.js");
  return page;
}

test("local enrollment uses the trimmed label as both passkey user names", async () => {
  const page = enrollPage({ [ENROLL_PROOF_KEY]: PROOF }, { reply: server() });
  page.byId["label-input"].value = "  Travel key  ";
  page.byId["enroll-btn"].listeners.click[0]();
  await until(() => page.byId["confirmation-code"].textContent !== "", "the enrollment confirmation code");
  assert.equal(page.credentialCalls.length, 1);
  const user = page.credentialCalls[0].publicKey.user;
  assert.equal(user.name, "Travel key");
  assert.equal(user.displayName, "Travel key");
  assert.equal(JSON.parse(page.fetches[1].init.body).label, "Travel key");
});

test("local enrollment with an empty label stops before the ceremony", async () => {
  for (const label of ["", "   "]) {
    const page = enrollPage({ [ENROLL_PROOF_KEY]: PROOF }, { reply: server() });
    page.byId["label-input"].value = label;
    page.byId["enroll-btn"].listeners.click[0]();
    assert.equal(page.byId.status.textContent, "Enter a label first.");
    assert.notEqual(page.byId["enroll-btn"].disabled, true);
    assert.equal(page.credentialCalls.length, 0);
    assert.equal(page.fetches.length, 0);

    page.byId["label-input"].value = "laptop";
    page.byId["enroll-btn"].listeners.click[0]();
    await until(() => page.byId["confirmation-code"].textContent !== "", "the confirmation code after fixing the label");
    assert.equal(page.byId["enroll-btn"].disabled, true);
    assert.equal(page.byId["confirmation-code"].textContent, VECTOR_CODE);
  }
});

test("enrollment registers over the server challenge and posts the authenticator response", async () => {
  const page = enrollPage({ [ENROLL_PROOF_KEY]: PROOF }, { reply: server() });
  page.byId["enroll-btn"].listeners.click[0]();
  await until(() => page.byId["confirmation-code"].textContent !== "", "the enrollment confirmation code");
  assert.equal(page.fetches.length, 2);
  const [challenge, posted] = page.fetches;
  assert.equal(challenge.url, "/enroll/challenge");
  assert.equal(challenge.init.method, "POST");
  assert.equal(challenge.init.headers["x-session-proof"], PROOF);
  assert.equal(challenge.init.headers["x-stellar-approval-csrf"], "e".repeat(64));

  assert.equal(page.credentialCalls.length, 1);
  const options = page.credentialCalls[0].publicKey;
  assert.deepEqual(Array.from(options.challenge), Array.from(VECTOR_CHALLENGE));
  assert.equal(options.rp.id, "localhost");
  assert.deepEqual(JSON.parse(JSON.stringify(options.pubKeyCredParams)), [{ type: "public-key", alg: -7 }]);
  assert.equal(options.attestation, "none");
  assert.equal(options.authenticatorSelection.userVerification, "required");
  assert.equal(options.authenticatorSelection.residentKey, "required");

  assert.equal(posted.url, "/enroll/credential");
  assert.equal(posted.init.headers["x-session-proof"], PROOF);
  assert.equal(posted.init.headers["x-stellar-approval-csrf"], "e".repeat(64));
  assert.deepEqual(JSON.parse(posted.init.body), {
    credential_id_b64url: b64url(VECTOR_ID),
    public_key_sec1_b64: b64url(VECTOR_KEY),
    label: "laptop",
    client_data_json: b64url(CLIENT_DATA),
    attestation_object: b64url(ATTESTATION_OBJECT),
  });

  assert.equal(page.byId["confirmation-code"].textContent, VECTOR_CODE);
  assert.equal(page.byId["confirmation-code"].hidden, false);
  assert.equal(page.byId.status.textContent,
    `Type the code ${VECTOR_CODE} at the terminal that started this enrollment. ` +
    "The terminal shows the result; this page does not change. If it reports an error, run the command again. " +
    "The credential is enrolled only after the terminal accepts the code, and it must still be added to this " +
    "profile's [remote_approval] allowed_credentials list before it can approve anything.");
  assert.equal(page.documentElement.attributes["data-state"], "ok");
  assert.doesNotMatch(page.byId.status.textContent, /Enrolled/);
  assert.equal(page.byId["enroll-btn"].disabled, true);
});

for (const [name, setup, code] of [
  ["challenge", { challenge: Uint8Array.from(VECTOR_CHALLENGE, (b, i) => (i === 0 ? b ^ 1 : b)) }, "641f-fb30-29a4-176c"],
  ["credential ID", { id: Uint8Array.from(VECTOR_ID, (b, i) => (i === 0 ? b ^ 1 : b)) }, "852e-a601-133f-7a16"],
  ["key", { key: Uint8Array.from(VECTOR_KEY, (b, i) => (i === 64 ? b ^ 1 : b)) }, "edb8-5c46-9d41-ab10"],
  ["credential ID length", { id: new Uint8Array(32).fill(0xa5) }, "b449-2171-5701-0e67"],
]) {
  test(`the confirmation code changes with the ${name}, as the Rust vectors do`, async () => {
    const page = enrollPage(
      { [ENROLL_PROOF_KEY]: PROOF },
      {
        reply: server({ challenge: setup.challenge }),
        credential: () => makeCredential({ id: setup.id, key: setup.key }),
      }
    );
    page.byId["enroll-btn"].listeners.click[0]();
    await until(() => page.byId["confirmation-code"].textContent !== "", `the confirmation code for ${name}`);
    assert.equal(page.byId["confirmation-code"].textContent, code);
  });
}

test("the page shows the code of its own ceremony, never one the server names", async () => {
  const page = enrollPage(
    { [ENROLL_PROOF_KEY]: PROOF },
    { reply: server({ credentialBody: { status: "awaiting_confirmation", code: "0000-0000-0000-0000" } }) }
  );
  page.byId["enroll-btn"].listeners.click[0]();
  await until(() => page.byId["confirmation-code"].textContent !== "", "the ceremony's own confirmation code");
  assert.equal(page.byId["confirmation-code"].textContent, VECTOR_CODE);
});

test("a refused registration shows the server's error and no code", async () => {
  const page = enrollPage(
    { [ENROLL_PROOF_KEY]: PROOF },
    { reply: server({ credentialStatus: 400, credentialBody: { error: "registration_invalid" } }) }
  );
  page.byId["enroll-btn"].listeners.click[0]();
  await until(() => page.byId.status.textContent === "Enrollment failed: registration_invalid", "the registration refusal");
  assert.equal(page.fetches.length, 2);
  assert.equal(page.byId.status.textContent, "Enrollment failed: registration_invalid");
  assert.equal(page.byId["confirmation-code"].textContent, "");
  assert.equal(page.byId["confirmation-code"].hidden, true);
  assert.equal(page.byId["enroll-btn"].disabled, false);
});

test("a refused challenge request creates no passkey", async () => {
  const page = enrollPage(
    { [ENROLL_PROOF_KEY]: PROOF },
    { reply: () => jsonReply(409, { error: "already_completed" }) }
  );
  page.byId["enroll-btn"].listeners.click[0]();
  await until(() => page.byId.status.textContent === "Enrollment failed: already_completed", "the challenge refusal");
  assert.equal(page.fetches.length, 1);
  assert.equal(page.credentialCalls.length, 0);
  assert.equal(page.byId.status.textContent, "Enrollment failed: already_completed");
  assert.equal(page.byId["enroll-btn"].disabled, false);
});

test("enrollment without a stored proof creates no passkey and sends nothing", async () => {
  const page = enrollPage({ [INBOX_PROOF_KEY]: PROOF });
  page.byId["enroll-btn"].listeners.click[0]();
  await until(() => /no wallet session/.test(page.byId.status.textContent), "the missing session proof status");
  assert.equal(page.credentialCalls.length, 0);
  assert.equal(page.fetches.length, 0);
  assert.match(page.byId.status.textContent, /no wallet session/);
  assert.notEqual(page.byId["enroll-btn"].disabled, true);
});

for (const [name, attributes] of [
  ["no purpose", {}],
  ["an unknown purpose", { "enroll-data": { "data-purpose": "remote-mainnet" } }],
]) {
  test(`a page with ${name} creates no passkey and sends nothing`, async () => {
    const page = enrollPage({ [ENROLL_PROOF_KEY]: PROOF }, { attributes, reply: server() });
    page.byId["enroll-btn"].listeners.click[0]();
    await until(() => /no enrollment purpose/.test(page.byId.status.textContent), "the purpose refusal");
    assert.equal(page.credentialCalls.length, 0);
    assert.equal(page.fetches.length, 0);
    assert.notEqual(page.byId["enroll-btn"].disabled, true);
  });
}

test("enrollment disables Create passkey while pending and keeps it disabled after success", async () => {
  let resolveChallenge;
  let resolveCredential;
  const reply = (url) => {
    if (url === "/enroll/challenge") {
      return new Promise((resolve) => {
        resolveChallenge = resolve;
      });
    }
    return jsonReply(200, { status: "awaiting_confirmation" });
  };
  const page = enrollPage(
    { [ENROLL_PROOF_KEY]: PROOF },
    {
      reply,
      credential: () =>
        new Promise((resolve) => {
          resolveCredential = resolve;
        }),
    }
  );
  const btn = page.byId["enroll-btn"];
  assert.notEqual(btn.disabled, true);

  btn.listeners.click[0]();
  assert.equal(btn.disabled, true, "disabled while the challenge request is pending");
  assert.equal(page.fetches.length, 1);

  // A second click while the challenge is pending starts no second request.
  btn.listeners.click[0]();
  assert.equal(page.fetches.length, 1);
  assert.equal(page.credentialCalls.length, 0);

  resolveChallenge(
    jsonReply(200, {
      challenge: b64url(VECTOR_CHALLENGE),
      rp_id: "localhost",
      alg: -7,
      user_verification: "required",
      resident_key: "required",
      attestation: "none",
      timeout_ms: 300000,
    })
  );
  await until(() => page.credentialCalls.length === 1, "the passkey creation request");
  assert.equal(btn.disabled, true, "stays disabled while passkey creation is pending");

  // A second click while passkey creation is pending starts no second creation.
  btn.listeners.click[0]();
  assert.equal(page.fetches.length, 1);
  assert.equal(page.credentialCalls.length, 1);

  resolveCredential(defaultCredential());
  await until(() => page.byId["confirmation-code"].textContent !== "", "the confirmation code");
  assert.equal(btn.disabled, true, "stays disabled after credential is staged");
  const statusAfterSuccess = page.byId.status.textContent;
  assert.equal(page.byId["confirmation-code"].textContent, VECTOR_CODE);
  assert.match(statusAfterSuccess, /^Type the code/);

  // A click after success starts no new request and preserves the code and status.
  btn.listeners.click[0]();
  assert.equal(page.fetches.length, 2);
  assert.equal(page.credentialCalls.length, 1);
  assert.equal(btn.disabled, true);
  assert.equal(page.byId["confirmation-code"].textContent, VECTOR_CODE);
  assert.equal(page.byId.status.textContent, statusAfterSuccess);
});

for (const [name, setup, expectedStatus] of [
  [
    "passkey rejection",
    (attempt) => ({
      reply: server(),
      credential: () => {
        if (attempt() === 1) {
          throw Object.assign(new Error("user canceled"), { name: "NotAllowedError" });
        }
        return defaultCredential();
      },
    }),
    /Passkey creation failed/,
  ],
  [
    "refused challenge",
    (attempt) => ({
      reply: (url) => (attempt() === 1 ? jsonReply(409, { error: "already_completed" }) : server()(url)),
      credential: defaultCredential,
    }),
    /Enrollment failed: already_completed/,
  ],
  [
    "refused credential",
    (attempt) => ({
      reply: (url) =>
        attempt() === 1
          ? server({ credentialStatus: 400, credentialBody: { error: "registration_invalid" } })(url)
          : server()(url),
      credential: defaultCredential,
    }),
    /Enrollment failed: registration_invalid/,
  ],
  [
    "transport failure",
    (attempt) => ({
      reply: (url) => (attempt() === 1 ? Promise.reject(new TypeError("network down")) : server()(url)),
      credential: defaultCredential,
      globals: { console: { error() {} } },
    }),
    /could not reach the wallet/,
  ],
  [
    "unusable authenticator key",
    (attempt) => ({
      reply: server(),
      credential: () => {
        if (attempt() === 1) {
          return { rawId: VECTOR_ID.slice().buffer, response: { getPublicKey: () => null } };
        }
        return defaultCredential();
      },
    }),
    /usable public key/,
  ],
]) {
  test(`enrollment re-enables Create passkey on ${name} and allows a retry`, async () => {
    let tries = 0;
    const hooks = setup(() => tries);
    const page = enrollPage({ [ENROLL_PROOF_KEY]: PROOF }, hooks);
    const btn = page.byId["enroll-btn"];

    tries = 1;
    btn.listeners.click[0]();
    assert.equal(btn.disabled, true);
    await until(() => expectedStatus.test(page.byId.status.textContent), `the ${name} error`);
    assert.equal(btn.disabled, false, "re-enabled after failure");
    assert.equal(page.byId["confirmation-code"].textContent, "");

    tries = 2;
    btn.listeners.click[0]();
    assert.equal(btn.disabled, true, "disabled again during retry");
    await until(() => page.byId["confirmation-code"].textContent !== "", "the retry confirmation code");
    assert.equal(btn.disabled, true, "stays disabled after retry succeeds");
    assert.equal(page.byId["confirmation-code"].textContent, VECTOR_CODE);
    assert.match(page.byId.status.textContent, /^Type the code/);
  });
}

const VIEW_DIGEST = "ab".repeat(32);
const CHANGED = {
  error: "approval.presence_changed",
  message: "The consent details have changed; reload the approval page and review them again.",
};

const STANDARD_PAGE_ELEMENTS = [
  "approve-btn", "reject-btn", "approve-note", "revoke-btn", "revoke-note", "expiry-line", "revoke-result", "result",
];

function digestDetailPage(reply) {
  const page = browser({
    islands: {
      "approval-data": {
        nonce: "NONCE", csrf: "c".repeat(64), activity_csrf: "d".repeat(64),
        approvable: true, view_digest: VIEW_DIGEST,
      },
      "revoke-data": { nonce: "NONCE", csrf: "c".repeat(64), storageKey: INBOX_PROOF_KEY },
    },
    elements: STANDARD_PAGE_ELEMENTS,
    storage: { [INBOX_PROOF_KEY]: PROOF },
    reply,
  });
  page.run("./app_shared.js");
  page.run("./app.js");
  return page;
}

function remoteDetailPage(reply, credential = () => { throw new Error("no passkey is asked for in this test"); }) {
  const page = browser({
    islands: {
      "approval-data": { nonce: "NONCE", csrf: "c".repeat(64), approvable: true, view_digest: VIEW_DIGEST },
    },
    elements: STANDARD_PAGE_ELEMENTS,
    reply,
    credential,
  });
  page.run("./app_shared.js");
  page.run("../../../stellar-agent-approval-remote/src/web/app.js");
  return page;
}

test("the loopback approve posts the island digest", () => {
  const page = digestDetailPage();
  page.byId["approve-btn"].listeners.click[0]();
  assert.equal(page.fetches.length, 1);
  const { url, init } = page.fetches[0];
  assert.equal(url, "/approval/NONCE/approve");
  assert.equal(init.headers["Content-Type"], "application/json");
  assert.deepEqual(JSON.parse(init.body), { view_digest: VIEW_DIGEST });
});

test("an approved rule proposal hands the attestation over for the agent", async () => {
  const page = digestDetailPage(() => jsonReply(200, { status: "attested", message: "Approved.", attestation: "BLOB" }));
  page.byId["approve-btn"].listeners.click[0]();
  const result = page.byId.result;
  await until(() => result.children.length > 1, "the attestation");
  assert.equal(result.children[0].textContent, "Approved.");
  assert.equal(result.children[1].textContent,
    "Give this attestation to your agent, which needs it to finish the request:");
  assert.equal(result.children[2].value, "BLOB");
});

const RAW = Uint8Array.of(1).buffer;
const ASSERTION = { id: "credential", response: { authenticatorData: RAW, clientDataJSON: RAW, signature: RAW } };
// The two detail pages, each with `reply` as the answer to its decision.
const DECIDING_PAGES = [
  ["loopback", (reply) => digestDetailPage(reply)],
  ["remote", (reply) => remoteDetailPage(
    (url) => (url.endsWith("/challenge") ? jsonReply(200, { challenge: "AQ" }) : reply()), () => ASSERTION)],
];

for (const [server, open] of DECIDING_PAGES) {
  for (const [status, message] of FINAL_ANSWERS) {
    test(`the ${server} page shows the sentence of ${status} alone and ends the page`, async () => {
      const page = open(() => jsonReply(200, { status, message }));
      page.byId["approve-btn"].listeners.click[0]();
      const { result } = page.byId;
      await until(() => page.documentElement.attributes["data-state"] === "ok", "the answer");
      assert.deepEqual(result.children.map((child) => child.textContent), [message]);
      assert.deepEqual(openElements(page), []);
    });
  }

  test(`the ${server} page keeps both buttons after an answer that decides nothing`, async () => {
    const page = open(() => jsonReply(200, { status: "user_mismatch" }));
    page.byId["approve-btn"].listeners.click[0]();
    await until(() => page.documentElement.attributes["data-state"] === "ok", "the answer");
    assert.equal(page.byId.result.children[0].textContent, "Status: user_mismatch");
    assert.notEqual(page.byId["approve-btn"].disabled, true);
    assert.notEqual(page.byId["reject-btn"].disabled, true);
    assert.ok(openElements(page).includes("revoke-note"));
  });
}

// A decision and a block that wait at the same time on the standard page.
function racingStandardPage(action) {
  const decision = deferred();
  const block = deferred();
  const page = digestDetailPage((url) => (url.endsWith("/revoke") ? block : decision).promise);
  page.run("./revoke.js");
  page.byId[`${action}-btn`].listeners.click[0]();
  page.byId["revoke-btn"].listeners.click[0]({ isTrusted: true });
  assert.equal(page.byId.result.textContent, "Working…");
  return { page, decision, block };
}

for (const action of ["approve", "reject"]) {
  for (const [late, reply] of LATE_ANSWERS) {
    test(`a standard ${action} that ${late} after a block changes nothing`, async () => {
      const { page, decision, block } = racingStandardPage(action);
      block.resolve(await blockedReply());
      await settle();
      reply(decision);
      await settle();
      assert.equal(page.byId["revoke-result"].textContent, BLOCKED_MESSAGE);
      assert.equal(page.byId.result.textContent, "");
      assert.deepEqual(page.byId.result.children, []);
      assert.equal(page.documentElement.attributes["data-state"], "ok");
      assert.deepEqual(openElements(page), []);
    });
  }
}

for (const [late, reply] of LATE_ANSWERS) {
  test(`a block that ${late} after a standard approval changes nothing`, async () => {
    const { page, decision, block } = racingStandardPage("approve");
    decision.resolve(await jsonReply(200, { status: "attested", message: APPROVED_MESSAGE }));
    await settle();
    reply(block);
    await settle();
    assert.deepEqual(page.byId.result.children.map((child) => child.textContent), [APPROVED_MESSAGE]);
    assert.equal(page.byId["revoke-result"].textContent, "");
    assert.deepEqual(openElements(page), []);
  });
}

// The remote page can run a second decision while the first one waits.
for (const [step, answers] of [
  ["challenge", LATE_ANSWERS],
  ["passkey prompt", [
    ["is signed", (waiting) => waiting.resolve(ASSERTION)],
    ["is dismissed", (waiting) => waiting.reject(new Error("the prompt was dismissed"))],
  ]],
  ["decision", LATE_ANSWERS],
]) {
  for (const [late, reply] of answers) {
    test(`a remote rejection whose ${step} ${late} after an approval changes nothing`, async () => {
      const approval = deferred();
      const waiting = deferred();
      let rejecting = false;
      const answer = (reached, value) => (rejecting && step === reached ? waiting.promise : value);
      const page = remoteDetailPage(
        (url) => (url.endsWith("/challenge")
          ? answer("challenge", jsonReply(200, { challenge: "AQ" }))
          : answer("decision", approval.promise)),
        () => answer("passkey prompt", ASSERTION),
      );
      page.byId["approve-btn"].listeners.click[0]();
      await settle();
      rejecting = true;
      page.byId["reject-btn"].listeners.click[0]();
      await settle();
      approval.resolve(await jsonReply(200, { status: "attested", message: APPROVED_MESSAGE }));
      await settle();
      const requests = page.fetches.length;
      reply(waiting);
      await settle();
      assert.deepEqual(page.byId.result.children.map((child) => child.textContent), [APPROVED_MESSAGE]);
      assert.equal(page.byId.result.textContent, "");
      assert.equal(page.byId.result.className, "result");
      assert.equal(page.documentElement.attributes["data-state"], "ok");
      assert.equal(page.fetches.length, requests, "nothing more is sent");
    });
  }
}

test("the remote approve posts it to the challenge route", () => {
  const page = remoteDetailPage(() => new Promise(() => {}));
  page.byId["approve-btn"].listeners.click[0]();
  assert.equal(page.fetches.length, 1);
  const { url, init } = page.fetches[0];
  assert.equal(url, "/approval/NONCE/challenge");
  assert.equal(init.method, "POST");
  assert.equal(init.headers["content-type"], "application/json");
  assert.equal(init.headers["x-stellar-remote-approval-csrf"], "c".repeat(64));
  assert.deepEqual(JSON.parse(init.body), { view_digest: VIEW_DIGEST });
});

// "-_-_AQ" is the unpadded base64url form of these bytes ("+/+/AQ==").
test("the remote ceremony signs the minted challenge and posts the assertion in base64url", async () => {
  const raw = Uint8Array.of(251, 255, 191, 1).buffer;
  const page = remoteDetailPage(
    (url) => jsonReply(200, url.endsWith("/challenge") ? { challenge: "-_-_AQ" } : { status: "attested" }),
    () => ({ id: "credential", response: { authenticatorData: raw, clientDataJSON: raw, signature: raw } }),
  );
  page.byId["approve-btn"].listeners.click[0]();
  await until(() => page.fetches.length === 2, "the decision");
  assert.deepEqual([...page.credentialCalls[0].publicKey.challenge], [251, 255, 191, 1]);
  assert.deepEqual(JSON.parse(page.fetches[1].init.body).assertion.response,
    { authenticator_data: "-_-_AQ", client_data_json: "-_-_AQ", signature: "-_-_AQ" });
});

test("a reject posts no digest", () => {
  const local = digestDetailPage();
  local.byId["reject-btn"].listeners.click[0]();
  assert.equal(local.fetches[0].url, "/approval/NONCE/reject");
  assert.equal(local.fetches[0].init.body, undefined);
  const remote = remoteDetailPage(() => new Promise(() => {}));
  remote.byId["reject-btn"].listeners.click[0]();
  assert.equal(remote.fetches[0].url, "/approval/NONCE/challenge");
  assert.equal(remote.fetches[0].init.body, undefined);
});

test("a refusal shows its code and message", async () => {
  const page = digestDetailPage(() => jsonReply(409, CHANGED));
  page.byId["approve-btn"].listeners.click[0]();
  const result = page.byId.result;
  await until(() => result.children.length === 2, "the refusal");
  assert.equal(result.className, "result refused");
  assert.equal(result.children[0].textContent, "Not recorded: approval.presence_changed");
  assert.equal(result.children[1].textContent, CHANGED.message);
  assert.equal(page.documentElement.attributes["data-state"], "error");
});

test("a refused challenge asks for no passkey", async () => {
  const page = remoteDetailPage(() => jsonReply(409, CHANGED));
  page.byId["approve-btn"].listeners.click[0]();
  const result = page.byId.result;
  await until(() => result.children.length === 2, "the refusal");
  assert.equal(page.credentialCalls.length, 0);
  assert.equal(page.fetches.length, 1, "no decision is posted");
  assert.equal(result.className, "result refused");
  assert.equal(result.children[0].textContent, "Not recorded: approval.presence_changed");
  assert.equal(result.children[1].textContent, CHANGED.message);
  assert.equal(page.documentElement.attributes["data-state"], "error");
});

const DECISION_FAILURES = [
  ...LOST_REPLIES.map(([name, reply]) => [name, reply, NO_ANSWER]),
  ["is HTTP 503 without JSON", () => bareReply(503), "Not recorded: HTTP 503"],
];
const UNSENT = "Not recorded: the request failed. Reload this page and try again.";
// A refusal renders as paragraphs, every other failure as the element's text.
const shownText = (result) => result.children[0]?.textContent ?? result.textContent;

for (const action of ["approve", "reject"]) {
  for (const [name, reply, text] of DECISION_FAILURES) {
    test(`a loopback ${action} whose answer ${name} shows "${text}"`, async () => {
      const page = digestDetailPage(reply);
      page.byId[`${action}-btn`].listeners.click[0]();
      const { result } = page.byId;
      await until(() => page.documentElement.attributes["data-state"] === "error", "the failure");
      assert.equal(result.className, "result refused");
      assert.equal(shownText(result), text);
      assert.notEqual(page.byId["approve-btn"].disabled, true);
      assert.notEqual(page.byId["reject-btn"].disabled, true);
    });
  }

  for (const [step, name, reply, text] of [
    ...DECISION_FAILURES.map((failure) => ["decision", ...failure]),
    ["challenge", "never comes", lostAnswer, UNSENT],
    ["passkey prompt", "never comes", null, UNSENT],
  ]) {
    test(`a remote ${action} whose ${step} answer ${name} shows "${text}"`, async () => {
      const page = remoteDetailPage(
        (url) => (url.endsWith(`/${step}`) ? reply() : jsonReply(200, { challenge: "AQ" })),
        () => {
          if (step === "passkey prompt") throw new Error("the prompt was dismissed");
          return ASSERTION;
        },
      );
      page.byId[`${action}-btn`].listeners.click[0]();
      const { result } = page.byId;
      await until(() => page.documentElement.attributes["data-state"] === "error", "the failure");
      assert.equal(result.className, "result refused");
      assert.equal(shownText(result), text);
      assert.notEqual(page.byId["approve-btn"].disabled, true);
      assert.notEqual(page.byId["reject-btn"].disabled, true);
      assert.equal(page.fetches.some(({ url }) => url.endsWith("/decision")), step === "decision");
    });
  }
}
