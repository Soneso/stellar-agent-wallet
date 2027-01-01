// The mainnet approval credential enrollment page. The server renders
// data-purpose="mainnet-approval"; the page then stores and reads its own
// session proof key and derives the confirmation code under the mainnet
// domain. The vectors are those of the Rust test
// `presence_confirmation_code_vectors_match_browser`: challenge 0x00..0x1f,
// credential ID sixteen 0xa5 bytes, key 0x04 followed by 0x01..0x40.

import { test } from "node:test";
import assert from "node:assert/strict";
import {
  APPROVED_MESSAGE, BLOCKED_MESSAGE, FINAL_ANSWERS, LATE_ANSWERS, LOST_REPLIES, NO_ANSWER, OPEN_REQUEST_ELEMENTS, b64url, bareReply,
  blockedReply, brokenReply, browser, deferred, jsonReply, lostAnswer, openElements, settle, until,
} from "./browser_harness.mjs";

const CANCELED_MESSAGE = "The approval on this page is canceled. An approval that you gave on another page still counts.";
const PRESENCE_ENROLL_PROOF_KEY = "stellar-agent-mainnet-approval-enroll-session-proof";
const OPERATOR_PROOF_KEY = "stellar-agent-operator-enroll-session-proof";
const PROOF = "cd".repeat(32);

const VECTOR_CHALLENGE = Uint8Array.from({ length: 32 }, (_, i) => i);
const VECTOR_ID = new Uint8Array(16).fill(0xa5);
const VECTOR_KEY = Uint8Array.from({ length: 65 }, (_, i) => (i === 0 ? 4 : i));
const PRESENCE_CODE = "415b-db8a-ac00-4222";
const OPERATOR_CODE = "305b-4244-62ef-fd53";

function credential({ id = VECTOR_ID, key = VECTOR_KEY } = {}) {
  const spki = new Uint8Array(26 + key.length);
  spki.fill(0x30, 0, 26);
  spki.set(key, 26);
  return {
    rawId: id.slice().buffer,
    response: {
      getPublicKey: () => spki.buffer,
      clientDataJSON: new TextEncoder().encode('{"type":"webauthn.create"}').buffer,
      attestationObject: Uint8Array.from([0xa3, 0x01, 0x02]).buffer,
    },
  };
}

function server(challenge = VECTOR_CHALLENGE, rpId = "localhost") {
  return (url) => {
    if (url === "/enroll/challenge") {
      return jsonReply(200, {
        challenge: b64url(challenge),
        rp_id: rpId,
        alg: -7,
        user_verification: "required",
        resident_key: "required",
        attestation: "none",
        timeout_ms: 300000,
      });
    }
    return jsonReply(200, { status: "awaiting_confirmation" });
  };
}

function presencePage(storage, { challenge, id, key, rpId = "localhost", reply, credential: makeCred, attributes } = {}) {
  const page = browser({
    islands: { "enroll-data": { csrfToken: "f".repeat(64), rpId } },
    attributes: attributes ?? { "enroll-data": { "data-purpose": "mainnet-approval" } },
    elements: ["label-input", "enroll-btn", "status", "confirmation-code"],
    storage,
    reply: reply ?? server(challenge, rpId),
    credential: makeCred ?? (() => credential({ id, key })),
  });
  page.byId["label-input"].value = "laptop";
  page.run("../operator_enroll/web/operator-enroll.js");
  return page;
}

test("the mainnet page shows the mainnet code and names the owner's signature", async () => {
  const page = presencePage({ [PRESENCE_ENROLL_PROOF_KEY]: PROOF });
  page.byId["enroll-btn"].listeners.click[0]();
  await until(() => page.byId["confirmation-code"].textContent !== "", "the mainnet confirmation code");
  assert.equal(page.byId["confirmation-code"].textContent, PRESENCE_CODE);
  assert.notEqual(PRESENCE_CODE, OPERATOR_CODE);
  const [challenge, posted] = page.fetches;
  assert.equal(challenge.init.headers["x-session-proof"], PROOF);
  assert.equal(posted.init.headers["x-session-proof"], PROOF);
  assert.equal(page.credentialCalls[0].publicKey.rp.id, "localhost");
  assert.match(page.byId.status.textContent, /the wallet adds the passkey to the rules/);
  assert.match(page.byId.status.textContent, /only after the owner signs the rules/);
  assert.doesNotMatch(page.byId.status.textContent, /allowed_credentials/);
  assert.equal(page.byId["enroll-btn"].disabled, true);
});

for (const [name, setup, code] of [
  ["challenge", { challenge: Uint8Array.from(VECTOR_CHALLENGE, (b, i) => (i === 0 ? b ^ 1 : b)) }, "67f8-9765-fe91-7daf"],
  ["credential ID", { id: Uint8Array.from(VECTOR_ID, (b, i) => (i === 0 ? b ^ 1 : b)) }, "b965-512c-4df9-c87d"],
  ["key", { key: Uint8Array.from(VECTOR_KEY, (b, i) => (i === 64 ? b ^ 1 : b)) }, "504b-3195-bc18-cf46"],
  ["credential ID length", { id: new Uint8Array(32).fill(0xa5) }, "1c3b-c8a8-faf5-58cb"],
]) {
  test(`the mainnet code changes with the ${name}, as the Rust vectors do`, async () => {
    const page = presencePage({ [PRESENCE_ENROLL_PROOF_KEY]: PROOF }, setup);
    page.byId["enroll-btn"].listeners.click[0]();
    await until(() => page.byId["confirmation-code"].textContent !== "", `the mainnet code for ${name}`);
    assert.equal(page.byId["confirmation-code"].textContent, code);
  });
}

test("the operator enrollment proof does not open a mainnet ceremony", async () => {
  const page = presencePage({ [OPERATOR_PROOF_KEY]: PROOF });
  page.byId["enroll-btn"].listeners.click[0]();
  await until(() => /no wallet session/.test(page.byId.status.textContent), "the missing mainnet proof status");
  assert.equal(page.credentialCalls.length, 0);
  assert.equal(page.fetches.length, 0);
  assert.notEqual(page.byId["enroll-btn"].disabled, true);
});

for (const [originName, rpId] of [
  ["loopback", "localhost"],
  ["signed-origin", "approve.example.invalid"],
]) {
  test(`mainnet ${originName} enrollment disables Create passkey while pending and after success`, async () => {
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
    const page = presencePage(
      { [PRESENCE_ENROLL_PROOF_KEY]: PROOF },
      {
        rpId,
        reply,
        credential: () =>
          new Promise((resolve) => {
            resolveCredential = resolve;
          }),
      }
    );
    const btn = page.byId["enroll-btn"];

    btn.listeners.click[0]();
    assert.equal(btn.disabled, true);
    btn.listeners.click[0]();
    assert.equal(page.fetches.length, 1);

    resolveChallenge(
      jsonReply(200, {
        challenge: b64url(VECTOR_CHALLENGE),
        rp_id: rpId,
        alg: -7,
        user_verification: "required",
        resident_key: "required",
        attestation: "none",
        timeout_ms: 300000,
      })
    );
    await until(() => page.credentialCalls.length === 1, `the ${originName} passkey creation`);
    assert.equal(page.credentialCalls[0].publicKey.rp.id, rpId);
    assert.equal(btn.disabled, true);
    btn.listeners.click[0]();
    assert.equal(page.credentialCalls.length, 1);

    resolveCredential(credential());
    await until(() => page.byId["confirmation-code"].textContent !== "", `the ${originName} confirmation code`);
    assert.equal(btn.disabled, true);
    const statusAfterSuccess = page.byId.status.textContent;
    assert.equal(page.byId["confirmation-code"].textContent, PRESENCE_CODE);
    assert.equal(statusAfterSuccess,
      `Type the code ${PRESENCE_CODE} at the terminal that started this enrollment. ` +
      "The terminal shows the result; this page does not change. If it reports an error, run the command again. " +
      "After the terminal accepts the code, the wallet adds the passkey to the rules. " +
      "It can approve payments only after the owner signs the rules.");
    assert.equal(page.documentElement.attributes["data-state"], "ok");

    btn.listeners.click[0]();
    assert.equal(page.fetches.length, 2);
    assert.equal(page.credentialCalls.length, 1);
    assert.equal(btn.disabled, true);
    assert.equal(page.byId["confirmation-code"].textContent, PRESENCE_CODE);
    assert.equal(page.byId.status.textContent, statusAfterSuccess);
  });

  test(`mainnet ${originName} enrollment re-enables Create passkey on rejection and allows a retry`, async () => {
    let tries = 0;
    const page = presencePage(
      { [PRESENCE_ENROLL_PROOF_KEY]: PROOF },
      {
        rpId,
        credential: () => {
          if (tries === 1) {
            throw Object.assign(new Error("user canceled"), { name: "NotAllowedError" });
          }
          return credential();
        },
      }
    );
    const btn = page.byId["enroll-btn"];

    tries = 1;
    btn.listeners.click[0]();
    assert.equal(btn.disabled, true);
    await until(() => /Passkey creation failed/.test(page.byId.status.textContent), `the ${originName} rejection`);
    assert.equal(btn.disabled, false);

    tries = 2;
    btn.listeners.click[0]();
    assert.equal(btn.disabled, true);
    await until(() => page.byId["confirmation-code"].textContent !== "", `the ${originName} retry confirmation code`);
    assert.equal(btn.disabled, true);
    assert.equal(page.byId["confirmation-code"].textContent, PRESENCE_CODE);
    assert.equal(page.credentialCalls[1].publicKey.rp.id, rpId);
  });

  test(`mainnet ${originName} enrollment early returns leave Create passkey enabled`, () => {
    const blank = presencePage({ [PRESENCE_ENROLL_PROOF_KEY]: PROOF }, { rpId });
    blank.byId["label-input"].value = "   ";
    blank.byId["enroll-btn"].listeners.click[0]();
    assert.equal(blank.byId.status.textContent, "Enter a label first.");
    assert.notEqual(blank.byId["enroll-btn"].disabled, true);
    assert.equal(blank.fetches.length, 0);

    const noProof = presencePage({}, { rpId });
    noProof.byId["enroll-btn"].listeners.click[0]();
    assert.match(noProof.byId.status.textContent, /no wallet session/);
    assert.notEqual(noProof.byId["enroll-btn"].disabled, true);
    assert.equal(noProof.fetches.length, 0);

    const noPurpose = presencePage({ [PRESENCE_ENROLL_PROOF_KEY]: PROOF }, { rpId, attributes: {} });
    noPurpose.byId["enroll-btn"].listeners.click[0]();
    assert.match(noPurpose.byId.status.textContent, /no enrollment purpose/);
    assert.notEqual(noPurpose.byId["enroll-btn"].disabled, true);
    assert.equal(noPurpose.fetches.length, 0);
  });
}

const CONSENT_KEY = "stellar-agent-mainnet-presence-session-proof";
const INBOX_KEY = "stellar-agent-approval-session-proof";
const SESSION_ENDED = "The consent session has ended. Restart the command for a new link.";
const ASSERTION_REPLY = { status: "presence_verified" };
const CHALLENGE_REPLY = {
  challenge: b64url(VECTOR_CHALLENGE), request_id: "request", rp_id: "localhost", allow_credentials: [b64url(VECTOR_ID)], timeout_ms: 120000
};
// The consent page of `mode`: the ceremony of one command ("one_shot", with
// Cancel) or the inbox ("inbox", with Reject), served at a signed approval
// origin when `signedOrigin` is set. With `allElements` it holds every button and
// note, and /static/revoke.js can run on it. `replies` maps the action a POST
// names to its reply.
function consentPage({ webauthn = true, failure, mode = "one_shot", replies = {}, signedOrigin = false, allElements = false } = {}) {
  const raw = Uint8Array.of(1, 2, 3).buffer;
  const storageKey = mode === "inbox" ? INBOX_KEY : CONSENT_KEY;
  const island = { nonce: "nonce", csrf: "csrf", consent_view_digest: "digest", storageKey, mode };
  if (signedOrigin) island.signed_origin = true;
  const page = browser({
    webauthn,
    islands: { "presence-data": island, "revoke-data": island },
    elements: allElements ? [...OPEN_REQUEST_ELEMENTS, "execution-minutes", "presence-result", "revoke-result"]
      : ["presence-approve", mode === "inbox" ? "presence-reject" : "presence-cancel", "presence-result"],
    storage: { [storageKey]: PROOF },
    reply: (url) => {
      const action = url.split("/").at(-1);
      if (action in replies) return replies[action]();
      return jsonReply(200, action === "challenge" ? CHALLENGE_REPLY : action === "assertion" ? ASSERTION_REPLY : { status: "canceled" });
    },
    credential: () => {
      if (failure) throw { name: failure, message: "private exception" };
      return { rawId: raw, response: { authenticatorData: raw, clientDataJSON: raw, signature: raw } };
    }
  });
  page.run("./app_shared.js");
  return page;
}
test("the consent page requests pinned UV only on a trusted click and posts raw bytes", async () => {
  const page = consentPage(); page.run("./presence.js");
  assert.equal(page.fetches.length, 0);
  assert.deepEqual(page.intervals.map(({ callback, ms }) => [callback.name, ms]), [["refreshTimestamps", 1000]]);
  await page.byId["presence-approve"].listeners.click[0]({ isTrusted: false });
  assert.equal(page.fetches.length, 0);
  await page.byId["presence-approve"].listeners.click[0]({ isTrusted: true });
  assert.equal(page.credentialCalls.length, 1);
  const options = page.credentialCalls[0].publicKey;
  assert.equal(options.rpId, "localhost"); assert.equal(options.userVerification, "required");
  assert.equal(b64url(options.challenge), b64url(VECTOR_CHALLENGE));
  assert.equal(b64url(options.allowCredentials[0].id), b64url(VECTOR_ID));
  assert.equal(options.timeout, 120000);
  assert.equal(page.fetches[0].init.headers["X-Session-Proof"], PROOF);
  assert.deepEqual(JSON.parse(page.fetches[0].init.body), { consent_view_digest: "digest" });
  assert.deepEqual(JSON.parse(page.fetches[1].init.body), { request_id: "request", credential_id_b64url: "AQID", authenticator_data_b64url: "AQID", client_data_json_b64url: "AQID", signature_der_b64url: "AQID" });
  assert.equal(page.byId["presence-result"].textContent, "Presence verified. Check the command result.");
});
test("the consent page asks for the relying-party ID the challenge names", async () => {
  const signed = { ...CHALLENGE_REPLY, rp_id: "approve.example.invalid" };
  const page = consentPage({ replies: { challenge: () => jsonReply(200, signed) } });
  page.run("./presence.js");
  await page.byId["presence-approve"].listeners.click[0]({ isTrusted: true });
  assert.equal(page.credentialCalls.length, 1);
  assert.equal(page.credentialCalls[0].publicKey.rpId, "approve.example.invalid");
});
test("a challenge reply without a relying-party ID opens no ceremony", async () => {
  const unnamed = { ...CHALLENGE_REPLY };
  delete unnamed.rp_id;
  const page = consentPage({ replies: { challenge: () => jsonReply(200, unnamed) } });
  page.run("./presence.js");
  await page.byId["presence-approve"].listeners.click[0]({ isTrusted: true });
  assert.equal(page.credentialCalls.length, 0);
  assert.ok(page.fetches.every(({url}) => !url.endsWith("assertion")));
});
for (const [setup, reason] of [[{ webauthn: false }, "browser_unavailable"], [{ failure: "NotAllowedError" }, "authenticator_canceled"], [{ failure: "SecurityError" }, "browser_unavailable"]]) {
  test(`the consent page cancels safely with ${reason} ${JSON.stringify(setup)}`, async () => {
    const page = consentPage(setup); page.run("./presence.js");
    await page.byId["presence-approve"].listeners.click[0]({ isTrusted: true });
    assert.equal(JSON.parse(page.fetches.at(-1).init.body).reason, reason);
    assert.ok(page.fetches.every(({url}) => !url.endsWith("assertion")));
    assert.doesNotMatch(page.byId["presence-result"].textContent, /private exception/);
    assert.equal(page.byId["presence-result"].textContent, reason === "browser_unavailable"
      ? "Protected consent requires a browser with WebAuthn user verification; no approval is recorded."
      : CANCELED_MESSAGE);
  });
}
test("the explicit consent cancel button sends operator_cancel", async () => {
  const page = consentPage(); page.run("./presence.js");
  await page.byId["presence-cancel"].listeners.click[0]({ isTrusted: true });
  assert.equal(JSON.parse(page.fetches[0].init.body).reason, "operator_cancel");
  assert.equal(page.credentialCalls.length, 0);
});
test("an inbox approval renders the recorded attestation with the shared renderer", async () => {
  const page = consentPage({ mode: "inbox", replies: { assertion: () => jsonReply(200, { status: "attested", message: "Approved.", attestation: "BLOB", expires_at_unix_ms: 7 }) } });
  page.run("./presence.js");
  assert.equal(page.byId["presence-reject"].listeners.click.length, 1);
  await page.byId["presence-approve"].listeners.click[0]({ isTrusted: true });
  const result = page.byId["presence-result"];
  assert.equal(result.className, "result");
  assert.equal(result.children[0].textContent, "Approved.");
  const area = result.children.find((child) => child.name === "textarea");
  assert.equal(area.value, "BLOB");
  assert.ok(result.children.some((child) => child.textContent === "Copy attestation"));
  assert.equal("presence-approve" in page.byId, false);
});
test("an inbox approval without an attestation shows the next step alone", async () => {
  const page = consentPage({ mode: "inbox", replies: { assertion: () => jsonReply(200, { status: "attested", message: APPROVED_MESSAGE, expires_at_unix_ms: 7 }) } });
  page.run("./presence.js");
  await page.byId["presence-approve"].listeners.click[0]({ isTrusted: true });
  const result = page.byId["presence-result"];
  assert.deepEqual(result.children.map((child) => child.textContent), [APPROVED_MESSAGE]);
  assert.equal("presence-approve" in page.byId, false);
});
test("a ceremony approval keeps its fixed text and names the command", async () => {
  const page = consentPage({ replies: { assertion: () => jsonReply(200, { status: "presence_verified", request_id: "request" }) } });
  page.run("./presence.js");
  await page.byId["presence-approve"].listeners.click[0]({ isTrusted: true });
  assert.equal(page.byId["presence-result"].textContent, "Presence verified. Check the command result.");
  assert.equal(page.byId["presence-result"].children.length, 0);
});
for (const action of ["challenge", "assertion"]) {
  test(`the ${action} reply without a JSON body shows the ended session, never the parser text`, async () => {
    const page = consentPage({ mode: "inbox", replies: { [action]: () => bareReply(404) } });
    page.run("./presence.js");
    await page.byId["presence-approve"].listeners.click[0]({ isTrusted: true });
    assert.equal(page.byId["presence-result"].textContent, SESSION_ENDED);
    assert.doesNotMatch(page.byId["presence-result"].textContent, /JSON|Unexpected/);
    assert.equal(page.byId["presence-approve"].disabled, false);
    assert.notEqual(page.byId["presence-reject"].disabled, true);
  });
}
for (const [name, mode, action, button, failure, reply, text] of [
  ...LOST_REPLIES.flatMap(([failure, reply]) => [
    ["an inbox approval", "inbox", "assertion", "approve", failure, reply, NO_ANSWER],
    ["an inbox rejection", "inbox", "reject", "reject", failure, reply, NO_ANSWER],
  ]),
  ["an inbox challenge", "inbox", "challenge", "approve", "never comes", lostAnswer, "Failed to fetch"],
  ["a command's assertion", "one_shot", "assertion", "approve", "never comes", lostAnswer, "Failed to fetch"],
  ["a command's assertion", "one_shot", "assertion", "approve", "breaks off", () => brokenReply(200), "Failed to fetch"],
]) {
  test(`${name} whose answer ${failure} shows "${text}"`, async () => {
    const page = consentPage({ mode, replies: { [action]: reply } });
    page.run("./presence.js");
    await page.byId[`presence-${button}`].listeners.click[0]({ isTrusted: true });
    assert.equal(page.byId["presence-result"].className, "result refused");
    assert.equal(page.byId["presence-result"].textContent, text);
  });
}
test("a busy wallet shows its message and leaves Approve enabled", async () => {
  const message = "The wallet is busy with another request; try again.";
  const page = consentPage({ mode: "inbox", replies: { assertion: () => jsonReply(503, { error: "store_busy", message, retriable: true }) } });
  page.run("./presence.js");
  await page.byId["presence-approve"].listeners.click[0]({ isTrusted: true });
  assert.equal(page.byId["presence-result"].textContent, message);
  assert.equal(page.byId["presence-approve"].disabled, false);
});
test("the texts of the consent script at a signed origin name no command", async () => {
  for (const [options, text] of [
    [{ replies: { challenge: () => bareReply(404) } }, "The consent session has ended. Sign in again."],
    [{}, "Presence verified. You can close this page."],
  ]) {
    const page = consentPage({ ...options, signedOrigin: true });
    page.run("./presence.js");
    await page.byId["presence-approve"].listeners.click[0]({ isTrusted: true });
    assert.equal(page.byId["presence-result"].textContent, text);
  }
});
test("a cancel reply without a JSON body shows the ended session", async () => {
  const page = consentPage({ replies: { cancel: () => bareReply(404) } });
  page.run("./presence.js");
  await page.byId["presence-cancel"].listeners.click[0]({ isTrusted: true });
  assert.equal(page.byId["presence-result"].textContent, SESSION_ENDED);
});
const REJECTED_MESSAGE = "Rejected. The wallet does not carry out this request.";
test("the inbox Reject posts the guarded rejection and renders its result", async () => {
  const page = consentPage({ mode: "inbox", replies: { reject: () => jsonReply(200, { status: "rejected", message: REJECTED_MESSAGE }) } });
  page.run("./presence.js");
  await page.byId["presence-reject"].listeners.click[0]({ isTrusted: false });
  assert.equal(page.fetches.length, 0);
  await page.byId["presence-reject"].listeners.click[0]({ isTrusted: true });
  assert.equal(page.fetches.length, 1);
  const [posted] = page.fetches;
  assert.equal(posted.url, "/approval/nonce/reject");
  assert.equal(posted.init.headers["X-Stellar-Approval-CSRF"], "csrf");
  assert.equal(posted.init.headers["X-Session-Proof"], PROOF);
  assert.equal(page.credentialCalls.length, 0);
  const result = page.byId["presence-result"];
  assert.equal(result.className, "result");
  assert.equal(result.children[0].textContent, REJECTED_MESSAGE);
  assert.equal("presence-approve" in page.byId, false);
});
test("a refused inbox rejection renders the server code", async () => {
  const page = consentPage({ mode: "inbox", replies: { reject: () => jsonReply(409, { error: "approval.presence_changed", message: "changed" }) } });
  page.run("./presence.js");
  await page.byId["presence-reject"].listeners.click[0]({ isTrusted: true });
  assert.equal(page.byId["presence-result"].className, "result refused");
  assert.equal(page.byId["presence-result"].children[0].textContent, "Not recorded: approval.presence_changed");
  assert.notEqual(page.byId["presence-approve"].disabled, true);
});
test("a signed-origin Reject runs the ceremony and posts its assertion with the rejection", async () => {
  const signed = { ...CHALLENGE_REPLY, rp_id: "approve.example.invalid" };
  const page = consentPage({ mode: "inbox", signedOrigin: true, replies: { challenge: () => jsonReply(200, signed), reject: () => jsonReply(200, { status: "rejected", message: REJECTED_MESSAGE }) } });
  page.run("./presence.js");
  await page.byId["presence-reject"].listeners.click[0]({ isTrusted: false });
  assert.equal(page.fetches.length, 0);
  await page.byId["presence-reject"].listeners.click[0]({ isTrusted: true });
  assert.equal(page.credentialCalls.length, 1);
  assert.equal(page.credentialCalls[0].publicKey.rpId, "approve.example.invalid");
  assert.equal(page.credentialCalls[0].publicKey.userVerification, "required");
  assert.deepEqual(page.fetches.map(({ url }) => url), ["/approval/nonce/challenge", "/approval/nonce/reject"]);
  const [challenge, posted] = page.fetches;
  assert.deepEqual(JSON.parse(challenge.init.body), { consent_view_digest: "digest" });
  assert.deepEqual(JSON.parse(posted.init.body), { request_id: "request", credential_id_b64url: "AQID", authenticator_data_b64url: "AQID", client_data_json_b64url: "AQID", signature_der_b64url: "AQID" });
  assert.equal(posted.init.headers["X-Stellar-Approval-CSRF"], "csrf");
  assert.equal(posted.init.headers["X-Session-Proof"], PROOF);
  const result = page.byId["presence-result"];
  assert.equal(result.className, "result");
  assert.equal(result.children[0].textContent, REJECTED_MESSAGE);
  assert.equal("presence-approve" in page.byId, false);
});
test("a signed-origin Reject whose ceremony is canceled posts no rejection", async () => {
  const page = consentPage({ mode: "inbox", signedOrigin: true, failure: "NotAllowedError" });
  page.run("./presence.js");
  await page.byId["presence-reject"].listeners.click[0]({ isTrusted: true });
  assert.ok(page.fetches.every(({ url }) => !url.endsWith("/reject")));
  assert.equal(JSON.parse(page.fetches.at(-1).init.body).reason, "authenticator_canceled");
  assert.notEqual(page.byId["presence-approve"].disabled, true);
  assert.notEqual(page.byId["presence-reject"].disabled, true);
});

test("an inbox authenticator cancel leaves both decisions available for a new ceremony", async () => {
  const page = consentPage({ mode: "inbox", failure: "NotAllowedError" });
  page.run("./presence.js");
  await page.byId["presence-approve"].listeners.click[0]({ isTrusted: true });
  assert.equal(page.byId["presence-result"].textContent, CANCELED_MESSAGE);
  assert.equal(page.byId["presence-approve"].disabled, false);
  assert.notEqual(page.byId["presence-reject"].disabled, true);
  await page.byId["presence-approve"].listeners.click[0]({ isTrusted: true });
  assert.equal(page.credentialCalls.length, 2);
  assert.deepEqual(page.fetches.map(({ url }) => url.split("/").at(-1)), ["challenge", "cancel", "challenge", "cancel"]);
});

test("a double click sends one cancel while Cancel is disabled", async () => {
  let complete;
  const page = consentPage({ replies: { cancel: () => new Promise((resolve) => { complete = resolve; }) } });
  page.run("./presence.js");
  const click = page.byId["presence-cancel"].listeners.click[0];
  const first = click({ isTrusted: true });
  assert.equal(page.byId["presence-cancel"].disabled, true);
  const second = click({ isTrusted: true });
  assert.equal(page.fetches.length, 1);
  await page.byId["presence-approve"].listeners.click[0]({ isTrusted: true });
  assert.equal(page.fetches.length, 1);
  complete(await jsonReply(200, { status: "canceled" }));
  await Promise.all([first, second]);
});

test("a failed cancel re-enables Cancel and allows a retry", async () => {
  const page = consentPage({ replies: { cancel: () => jsonReply(503, { message: "Try again." }) } });
  page.run("./presence.js");
  const click = page.byId["presence-cancel"].listeners.click[0];
  await click({ isTrusted: true });
  assert.equal(page.byId["presence-cancel"].disabled, false);
  assert.equal(page.byId["presence-result"].textContent, "Try again.");
  await click({ isTrusted: true });
  assert.equal(page.fetches.length, 2);
});

for (const action of ["challenge", "assertion"]) {
  for (const [mode, button] of [["inbox", "approve"], ["one_shot", "approve"], ...(action === "challenge" ? [["inbox", "reject"]] : [])]) {
    for (const [status, message] of FINAL_ANSWERS) {
      test(`a final ${status} ${action} reply to ${button} ends the ${mode} page with its sentence`, async () => {
        const page = consentPage({ mode, signedOrigin: button === "reject", allElements: true, replies: { [action]: () => jsonReply(200, { status, message }) } });
        page.run("./presence.js");
        await page.byId[`presence-${button}`].listeners.click[0]({ isTrusted: true });
        assert.deepEqual(openElements(page), []);
        const result = page.byId["presence-result"];
        assert.equal(result.className, "result");
        assert.deepEqual(result.children.map((line) => line.textContent), [message]);
        assert.equal(page.credentialCalls.length, action === "challenge" ? 0 : 1);
        assert.equal(page.fetches.length, action === "challenge" ? 1 : 2);
      });
    }
  }
  for (const [name, reply] of [
    ["unknown status", () => jsonReply(200, { status: "unknown" })],
    ["empty body", () => bareReply(200)],
    ["HTTP error", () => jsonReply(503, { status: "expired" })],
  ]) {
    test(`an ${name} ${action} reply keeps both inbox decisions available`, async () => {
      const page = consentPage({ mode: "inbox", replies: { [action]: reply } });
      page.run("./presence.js");
      await page.byId["presence-approve"].listeners.click[0]({ isTrusted: true });
      assert.equal(page.byId["presence-approve"].disabled, false);
      assert.notEqual(page.byId["presence-reject"].disabled, true);
      const requests = page.fetches.length;
      await page.byId["presence-approve"].listeners.click[0]({ isTrusted: true });
      assert.ok(page.fetches.length > requests);
    });
  }
}

for (const [outcome, setup, clicked] of [
  ["presence_verified", {}, "approve"],
  ["attested", { mode: "inbox", replies: { assertion: () => jsonReply(200, { status: "attested" }) } }, "approve"],
  ["grant_active", { mode: "inbox", replies: { assertion: () => jsonReply(200, { status: "grant_active" }) } }, "approve"],
  ["canceled", {}, "cancel"],
  ["authenticator_canceled", { failure: "NotAllowedError" }, "approve"],
  ["rejected", { mode: "inbox", replies: { reject: () => jsonReply(200, { status: "rejected" }) } }, "reject"],
]) {
  test(`the page keeps only the applicable timing after ${outcome}`, async () => {
    const page = consentPage({ ...setup, allElements: true });
    page.run("./presence.js");
    await page.byId[`presence-${clicked}`].listeners.click[0]({ isTrusted: true });
    assert.deepEqual(openElements(page), []);
    assert.equal("execution-minutes" in page.byId, ["attested", "grant_active", "presence_verified"].includes(outcome));
  });
}

// The inbox page with its block button. The answer of `step` waits; `replies`
// answers the other steps.
function racingInboxPage(step, replies = {}) {
  const waiting = deferred();
  const page = consentPage({ mode: "inbox", allElements: true, replies: {
    revoke: blockedReply, ...replies, [step]: () => waiting.promise,
  } });
  if (step === "prompt") page.context.navigator.credentials.get = () => waiting.promise;
  if (step === "cancel") page.context.navigator.credentials.get = () => Promise.reject({ name: "NotAllowedError" });
  page.run("./presence.js");
  page.run("./revoke.js");
  return { page, waiting };
}

const press = (page, id) => page.byId[id].listeners.click[0]({ isTrusted: true });

const DISMISSED = ["is dismissed", (waiting) => waiting.reject({ name: "NotAllowedError" })];
const SIGNED = ["is signed", (waiting) => {
  const raw = Uint8Array.of(1).buffer;
  waiting.resolve({ rawId: raw, response: { authenticatorData: raw, clientDataJSON: raw, signature: raw } });
}];
for (const [clicked, step, answers] of [
  ["approve", "challenge", LATE_ANSWERS],
  ["approve", "prompt", [DISMISSED, SIGNED]],
  ["approve", "assertion", LATE_ANSWERS],
  ["approve", "cancel", LATE_ANSWERS],
  ["reject", "reject", LATE_ANSWERS],
]) {
  for (const [late, reply] of answers) {
    test(`an inbox ${clicked} whose ${step} ${late} after a block changes nothing`, async () => {
      const { page, waiting } = racingInboxPage(step);
      const decision = press(page, `presence-${clicked}`);
      await settle();
      await press(page, "revoke-btn");
      const requests = page.fetches.length;
      reply(waiting);
      await decision;
      assert.equal(page.byId["revoke-result"].textContent, BLOCKED_MESSAGE);
      assert.equal(page.byId["presence-result"].textContent, "");
      assert.deepEqual(page.byId["presence-result"].children, []);
      assert.equal(page.fetches.length, requests, "nothing more is sent");
      assert.deepEqual(openElements(page), []);
    });
  }
}

for (const [late, reply] of LATE_ANSWERS) {
  test(`a block that ${late} after an inbox approval changes nothing`, async () => {
    const { page, waiting } = racingInboxPage("revoke", {
      assertion: () => jsonReply(200, { status: "attested", message: APPROVED_MESSAGE }),
    });
    const block = press(page, "revoke-btn");
    await press(page, "presence-approve");
    reply(waiting);
    await block;
    const { children } = page.byId["presence-result"];
    assert.deepEqual(children.map((child) => child.textContent), [APPROVED_MESSAGE]);
    assert.equal(page.byId["revoke-result"].textContent, "");
    assert.deepEqual(openElements(page), []);
  });
}

test("a retryable approval failure re-enables Approve", async () => {
  const page = consentPage({ allElements: true, replies: {
    assertion: () => jsonReply(503, { message: "Try again." }),
  } });
  page.run("./presence.js");
  await page.byId["presence-approve"].listeners.click[0]({ isTrusted: true });
  assert.equal(page.byId["presence-approve"].disabled, false);
  assert.notEqual(page.byId["presence-cancel"].disabled, true);
  assert.notEqual(page.byId["presence-reject"].disabled, true);
  assert.equal(page.byId["presence-result"].textContent, "Try again.");
  await page.byId["presence-approve"].listeners.click[0]({ isTrusted: true });
  assert.equal(page.credentialCalls.length, 2);
});

test("an unrecognized inbox assertion response leaves Approve available", async () => {
  const page = consentPage({ mode: "inbox", allElements: true, replies: {
    assertion: () => jsonReply(200, {}),
  } });
  page.run("./presence.js");
  await page.byId["presence-approve"].listeners.click[0]({ isTrusted: true });
  assert.equal(page.byId["presence-approve"].disabled, false);
  assert.notEqual(page.byId["presence-cancel"].disabled, true);
  assert.notEqual(page.byId["presence-reject"].disabled, true);
});
