// The minimal browser the page-script tests run in: a fresh VM context
// with a fake DOM, a recorded sessionStorage, a recorded fetch, and a manual
// clock, so a test observes exactly what a script stores, requests, and
// navigates to. Shared by app_shared.test.mjs, presence.test.mjs,
// revoke.test.mjs and the WebAuthn bridge's glue.test.mjs.

import { readFileSync } from "node:fs";
import { webcrypto } from "node:crypto";
import vm from "node:vm";

export function b64url(bytes) {
  return Buffer.from(bytes).toString("base64url");
}

export function jsonReply(status, body) {
  return Promise.resolve({ ok: status >= 200 && status < 300, status, json: () => Promise.resolve(body) });
}

// A complete body that is not JSON, as the bare 404 of an ended session is.
export function bareReply(status) {
  return Promise.resolve({
    ok: status >= 200 && status < 300, status,
    json: () => Promise.reject(new SyntaxError("Unexpected token N in JSON at position 0")),
  });
}

// A connection that breaks before the response, and one that breaks inside
// its body.
export const lostAnswer = () => Promise.reject(new TypeError("Failed to fetch"));
export function brokenReply(status) {
  return Promise.resolve({ ok: status >= 200 && status < 300, status, json: lostAnswer });
}

// The answers that end a request, each with the status and the sentence of the
// server.
export const APPROVED_MESSAGE = "Approved. Tell your agent to go on. If you ran a command yourself, run it again.";
export const CLOSED_MESSAGE = "This request is no longer open.";
export const BLOCKED_MESSAGE = "Blocked. This request can no longer be approved.";
export const FINAL_ANSWERS = [
  ["attested", APPROVED_MESSAGE],
  ["grant_active", APPROVED_MESSAGE],
  ["rejected", "Rejected. The wallet does not carry out this request."],
  ["already_resolved", CLOSED_MESSAGE],
  ["expired", "This request has expired. Ask your agent to make it again."],
  ["not_found", CLOSED_MESSAGE],
  ["revoked", BLOCKED_MESSAGE],
];

// Every button, note, and deadline that a page may show only while its request is open.
export const OPEN_REQUEST_ELEMENTS = [
  "approve-btn", "reject-btn", "presence-approve", "presence-reject", "presence-cancel",
  "revoke-btn", "approve-note", "revoke-note", "expiry-line",
];
export const openElements = (page) => OPEN_REQUEST_ELEMENTS.filter((id) => id in page.byId);

// A reply or a passkey prompt that ends only when the test says so.
export function deferred() {
  const pending = {};
  pending.promise = new Promise((resolve, reject) => Object.assign(pending, { resolve, reject }));
  return pending;
}

// Lets every callback of an answer that has arrived run.
export const settle = () => new Promise((resolve) => setImmediate(resolve));

// How an answer arrives after the page has its final one: as a success, as a
// refusal, or not at all.
export const LATE_ANSWERS = [
  ["succeeds", (waiting) => waiting.resolve(jsonReply(200, { status: "rejected", message: "late" }))],
  ["is refused", (waiting) => waiting.resolve(jsonReply(503, { status: "unavailable", message: "late" }))],
  ["is lost", (waiting) => waiting.reject(new TypeError("Failed to fetch"))],
];

// The answer to a block that takes effect.
export const blockedReply = () => jsonReply(200, { view: { state: "revoked" }, message: BLOCKED_MESSAGE });

// Every reply that leaves the outcome of a sent decision unknown, and the text
// each page shows for it.
export const NO_ANSWER = "No answer from the wallet, so the decision may be recorded. Reload this page to check.";
export const LOST_REPLIES = [
  ["never comes", lostAnswer],
  ["breaks off with HTTP 200", () => brokenReply(200)],
  ["breaks off with HTTP 503", () => brokenReply(503)],
  ["is HTTP 200 without JSON", () => bareReply(200)],
];

export function source(relative) {
  return readFileSync(new URL(relative, import.meta.url), "utf8");
}

export function fakeElement(name) {
  return {
    name,
    textContent: "",
    className: "",
    hidden: false,
    value: "",
    children: [],
    attributes: {},
    listeners: {},
    appendChild(child) {
      this.children.push(child);
      return child;
    },
    setAttribute(key, value) {
      this.attributes[key] = String(value);
    },
    getAttribute(key) {
      return key in this.attributes ? this.attributes[key] : null;
    },
    addEventListener(type, listener) {
      (this.listeners[type] ||= []).push(listener);
    },
  };
}

export function browser({
  islands = {},
  attributes = {},
  elements = [],
  // The title the server rendered.
  title = "",
  storage = {},
  storageThrows = false,
  webauthn = true,
  readBackDiffers = false,
  reply = () => new Promise(() => {}),
  credential = () => {
    throw new Error("this page creates no credential");
  },
  // Further globals the page script reads, such as a vendored library.
  globals = {},
} = {}) {
  const byId = {};
  const place = (id) => (byId[id] ||= Object.assign(fakeElement(id), { remove: () => delete byId[id] }));
  for (const [id, value] of Object.entries(islands)) {
    place(id).textContent = typeof value === "string" ? value : JSON.stringify(value);
  }
  for (const id of elements) {
    place(id);
  }
  for (const [id, values] of Object.entries(attributes)) {
    place(id);
    for (const [key, value] of Object.entries(values)) {
      byId[id].setAttribute(key, value);
    }
  }
  const stored = new Map(Object.entries(storage));
  const log = [];
  const fetches = [];
  const intervals = [];
  // The IDs of the stopped intervals; the ID of `intervals[i]` is `i + 1`.
  const cleared = [];
  const documentListeners = {};
  const clock = { now: 1_000_000 };
  const sessionStorage = {
    getItem(key) {
      if (storageThrows) throw new Error("storage denied");
      return stored.has(key) ? stored.get(key) : null;
    },
    setItem(key, value) {
      if (storageThrows) throw new Error("storage denied");
      log.push(["setItem", key]);
      stored.set(key, readBackDiffers ? "other" : String(value));
    },
  };
  class FakeDate extends Date {
    constructor(...args) {
      super(...(args.length ? args : [clock.now]));
    }
    static now() {
      return clock.now;
    }
  }
  const document = {
    documentElement: fakeElement("html"),
    title,
    getElementById(id) {
      return byId[id] || null;
    },
    createElement(tag) {
      return fakeElement(tag);
    },
    createTextNode(text) {
      return { textContent: text, children: [] };
    },
    addEventListener(type, listener) {
      (documentListeners[type] ||= []).push(listener);
    },
  };
  const credentialCalls = [];
  const context = {
    document,
    window: {
      sessionStorage,
      isSecureContext: webauthn,
      PublicKeyCredential: webauthn ? function () {} : undefined,
      location: {
        replace(url) {
          log.push(["replace", url]);
        },
      },
    },
    navigator: {
      credentials: {
        get(options) {
          credentialCalls.push(options);
          return Promise.resolve(credential());
        },
        create(options) {
          credentialCalls.push(options);
          return Promise.resolve(credential());
        },
      },
    },
    crypto: { getRandomValues: (array) => array.fill(3), subtle: webcrypto.subtle },
    btoa,
    atob,
    console,
    Date: FakeDate,
    setInterval(callback, ms) {
      intervals.push({ callback, ms });
      return intervals.length;
    },
    clearInterval(id) {
      cleared.push(id);
    },
    fetch(url, init) {
      fetches.push({ url, init: init || {} });
      return reply(url, init || {});
    },
  };
  Object.assign(context, globals);
  vm.createContext(context);
  return {
    context,
    document,
    documentElement: document.documentElement,
    byId,
    stored,
    log,
    fetches,
    intervals,
    cleared,
    clock,
    credentialCalls,
    run(file) {
      vm.runInContext(source(file), context, { filename: file });
    },
    dispatch(type, isTrusted) {
      for (const listener of documentListeners[type] || []) {
        listener({ type, isTrusted });
      }
    },
  };
}

export async function until(predicate, what) {
  const deadline = performance.now() + 5000;
  let turns = 0;
  while (!predicate()) {
    if (performance.now() >= deadline) {
      throw new Error(`Timed out waiting for ${what}`);
    }
    await new Promise((resolve) => setImmediate(resolve));
    if (++turns % 10 === 0) {
      await new Promise((resolve) => setTimeout(resolve, 0));
    }
  }
}
