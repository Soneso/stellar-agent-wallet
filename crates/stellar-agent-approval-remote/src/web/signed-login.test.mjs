import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

// Runs ./login.js on a `signed` page, which carries the #login-destination
// island, or on a `testnet` page, which does not.
async function login(page, destination, accepted = true, responses = []) {
  let click;
  const calls = [];
  const window = { location: { href: '' } };
  const status = { setAttribute() {}, textContent: '' };
  let challenge = 0;
  const context = {
    window, Uint8Array, atob, btoa,
    document: {
      documentElement: { setAttribute() {} },
      getElementById(id) {
        if (id === 'login-btn') return { addEventListener(_, callback) { click = callback; } };
        if (id === 'login-destination') {
          return page === 'signed' ? { textContent: JSON.stringify({ destination }) } : null;
        }
        return status;
      },
    },
    navigator: { credentials: { async get(options) {
      calls.push(options);
      return { id: 'credential', response: { authenticatorData: new Uint8Array([1]), clientDataJSON: new Uint8Array([2]), signature: new Uint8Array([3]) } };
    } } },
    async fetch(path, options) {
      calls.push({ path, options });
      if (path === '/login/challenge') {
        challenge += 1;
        return { ok: true, async json() { return { challenge: btoa(String.fromCharCode(challenge)), rp_id: 'approve.example.invalid' }; } };
      }
      const response = responses.shift();
      return response || { ok: accepted };
    },
  };
  vm.runInNewContext(readFileSync(new URL('./login.js', import.meta.url), 'utf8'), context);
  click();
  await new Promise(resolve => setImmediate(resolve));
  return { window, calls, status };
}

test('signed login navigates to the server destination and uses the signed RP', async () => {
  const { window, calls } = await login('signed', '/approval/selected-id');
  assert.equal(window.location.href, '/approval/selected-id');
  assert.equal(calls[1].publicKey.rpId, 'approve.example.invalid');
  assert.equal(calls[2].path, '/login/assertion');
  assert.equal(JSON.parse(calls[2].options.body).assertion.response.signature, 'Aw');
});

test('a refused signed login leaves navigation unchanged', async () => {
  assert.equal((await login('signed', '/approval/selected-id', false)).window.location.href, '');
});

test('testnet login keeps its inbox destination', async () => {
  const { window, calls } = await login('testnet', '/approval/selected-id');
  assert.equal(window.location.href, '/inbox');
  assert.equal(calls[1].publicKey.rpId, undefined);
});

function busy() {
  return { ok: false, status: 503, async json() { return { error: 'store_busy', retriable: true }; } };
}

for (const file of ['signed', 'testnet']) {
  test(`${file} login retries busy login with a fresh challenge and assertion`, async () => {
    const { window, calls } = await login(file, '/approval/selected-id', true, [busy(), busy(), busy()]);
    assert.equal(window.location.href, file === 'signed' ? '/approval/selected-id' : '/inbox');
    assert.deepEqual(calls.filter(call => call.publicKey).map(call => call.publicKey.challenge[0]), [1, 2, 3, 4]);
    assert.deepEqual(calls.filter(call => call.path).map(call => call.path), Array(4).fill(['/login/challenge', '/login/assertion']).flat());
  });

  test(`${file} login stops after three busy retries`, async () => {
    const { window, calls, status } = await login(file, '/inbox', true, Array.from({ length: 5 }, busy));
    assert.equal(window.location.href, '');
    assert.equal(calls.filter(call => call.path === '/login/assertion').length, 4);
    assert.equal(status.textContent, 'Wallet is busy. Try again.');
  });

  test(`${file} login does not retry invalid assertions or other unavailable responses`, async () => {
    for (const response of [
      { ok: false, status: 400 },
      { ok: false, status: 503, async json() { return { error: 'store_unavailable', retriable: false }; } },
    ]) {
      const { window, calls, status } = await login(file, '/inbox', true, [response]);
      assert.equal(window.location.href, '');
      assert.equal(calls.filter(call => call.path === '/login/assertion').length, 1);
      assert.equal(status.textContent, 'Sign-in failed. Try again.');
    }
  });
}

// The DER encoding of a P-256 public key, which ends with the uncompressed point.
const SPKI_BYTES = 91;
// The base64url length of that point: 65 bytes without padding.
const POINT_BASE64URL_CHARS = 87;

test('the enrollment command names the profile of the listener', async () => {
  // The island of `GET /enroll` for a profile called `it's "a" <b>`, as
  // `enroll_page_is_reachable_pre_auth` in routes.rs asserts it.
  const island = String.raw`{"profile_word":"'it'\"'\"'s \"a\" \u003cb\u003e'","rp_id":"approve.example.invalid"}`;
  let click;
  const outputs = [];
  const element = () => ({ setAttribute() {}, appendChild(child) { outputs.push(child); } });
  const context = {
    Uint8Array, btoa,
    crypto: { getRandomValues(bytes) { return bytes; } },
    document: {
      documentElement: element(),
      createElement: element,
      getElementById(id) {
        if (id === 'enroll-data') return { textContent: island };
        if (id === 'enroll-btn') return { addEventListener(_, callback) { click = callback; } };
        return element();
      },
    },
    navigator: { credentials: { async create() {
      return { rawId: new Uint8Array([1]), response: { getPublicKey() { return new Uint8Array(SPKI_BYTES); } } };
    } } },
  };
  vm.runInNewContext(readFileSync(new URL('./enroll.js', import.meta.url), 'utf8'), context);
  click();
  await new Promise(resolve => setImmediate(resolve));
  const command = outputs.find(output => output.id === 'enroll-command-output');
  assert.equal(command.value, [
    `stellar-agent approve operator enroll --profile 'it'"'"'s "a" <b>' \\`,
    '  --credential-id AQ \\',
    `  --public-key ${'A'.repeat(POINT_BASE64URL_CHARS)} \\`,
    '  --rp-id approve.example.invalid \\',
    '  --label "my-device" \\',
    '  --sign-count 0',
  ].join('\n'));
  assert.equal(command.value.split('\n').length, command.rows);
  assert.equal(command.wrap, 'off');
});
