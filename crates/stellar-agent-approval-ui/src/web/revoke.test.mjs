import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {
  BLOCKED_MESSAGE, CLOSED_MESSAGE, FINAL_ANSWERS, LOST_REPLIES, NO_ANSWER, OPEN_REQUEST_ELEMENTS, bareReply, browser,
  deferred, jsonReply, lostAnswer, openElements, settle
} from './browser_harness.mjs';

// The page loads /static/app-shared.js before /static/revoke.js.
const source = fs.readFileSync(new URL('./app_shared.js', import.meta.url), 'utf8') + '\n'
  + fs.readFileSync(new URL('./revoke.js', import.meta.url), 'utf8');

const REFUSED = 'The revocation request is refused.';

const RAW = Uint8Array.of(1).buffer;
const CREDENTIAL = { rawId: RAW, response: { authenticatorData: RAW, clientDataJSON: RAW, signature: RAW } };
const issuedChallenge = () => jsonReply(200, {
  challenge: 'AQ', rp_id: 'approve.example.invalid', allow_credentials: ['AQ'], timeout_ms: 1000, request_id: 'request'
});

// The page of an open request at a signed origin, which gets `challenge` and
// `revoke` as the answers to its two requests.
function signedPage({ challenge = issuedChallenge, revoke, credential = () => CREDENTIAL }) {
  const page = browser({
    islands: { 'revoke-data': { nonce: 'nonce', csrf: 'csrf', signed_origin: true, consent_view_digest: 'digest' } },
    elements: ['revoke-result', ...OPEN_REQUEST_ELEMENTS],
    reply: url => (url.endsWith('/challenge') ? challenge() : revoke()),
    credential
  });
  page.run('./app_shared.js');
  page.run('./revoke.js');
  return page;
}

test('revocation_action_posts_only_the_selected_record', async () => {
  for (const signed of [false, true]) {
    for (const omit of ['', 'session', 'csrf', ...(signed ? ['assertion'] : ['proof'])]) {
      const nonce = 'selected/nonce';
      const calls = [];
      let mutations = 0;
      let handler;
      const button = { disabled: false, addEventListener: (_, callback) => { handler = callback; }, remove() {} };
      const result = { textContent: '' };
      const data = { nonce, csrf: omit === 'csrf' ? '' : 'csrf', storageKey: 'proof-key',
        signed_origin: signed, consent_view_digest: 'digest' };
      const credential = { rawId: new Uint8Array([1]), response: {
        authenticatorData: new Uint8Array([2]), clientDataJSON: new Uint8Array([3]), signature: new Uint8Array([4])
      } };
      vm.runInNewContext(source, {
        document: { documentElement: { getAttribute: () => null }, getElementById: id => ({ 'revoke-data': { textContent: JSON.stringify(data) },
          'revoke-btn': button, 'revoke-result': result })[id] },
        window: { sessionStorage: { getItem: key => { assert.equal(key, 'proof-key'); return omit === 'proof' ? null : 'proof'; } } },
        navigator: { credentials: { get: async options => {
          assert.equal(options.publicKey.rpId, 'approve.example.invalid');
          assert.equal(options.publicKey.userVerification, 'required');
          return omit === 'assertion' ? null : credential;
        } } },
        Uint8Array, atob, btoa,
        fetch: async (path, options) => {
          calls.push(path);
          assert.ok(path.startsWith('/approval/selected%2Fnonce/'));
          assert.equal(options.method, 'POST');
          assert.equal(options.credentials, 'same-origin');
          const body = JSON.parse(options.body);
          const authorized = omit !== 'session' && options.headers['X-Stellar-Approval-CSRF'] === 'csrf'
            && (signed || options.headers['X-Session-Proof'] === 'proof');
          if (!authorized) { return { ok: false, json: async () => ({ error: 'refused', message: 'refused' }) }; }
          if (path.endsWith('/challenge')) {
            assert.equal(body.consent_view_digest, 'digest');
            return { ok: true, json: async () => ({ challenge: 'AQ', rp_id: 'approve.example.invalid',
              allow_credentials: ['AQ'], timeout_ms: 1000, request_id: 'request' }) };
          }
          assert.ok(path.endsWith('/revoke'));
          if (signed) {
            assert.equal(body.request_id, 'request');
            assert.equal(body.credential_id_b64url, 'AQ');
            assert.equal(body.authenticator_data_b64url, 'Ag');
            assert.equal(body.client_data_json_b64url, 'Aw');
            assert.equal(body.signature_der_b64url, 'BA');
          } else { assert.deepEqual(body, {}); }
          mutations++;
          return { ok: true, json: async () => ({ view: { state: 'revoked' }, message: BLOCKED_MESSAGE }) };
        }
      });
      await handler({ isTrusted: false });
      assert.equal(calls.length, 0);
      await handler({ isTrusted: true });
      assert.equal(mutations, omit ? 0 : 1, `${signed}/${omit}`);
      if (!omit) { assert.equal(result.textContent, BLOCKED_MESSAGE); }
    }
  }
});

for (const [step, name, answers, text, disabled] of [
  ...LOST_REPLIES.map(([name, reply]) => ['revoke', name, { revoke: reply }, NO_ANSWER, true]),
  ['revoke', 'is HTTP 503 without JSON', { revoke: () => bareReply(503) }, 'The revocation request is refused: HTTP 503', false],
  ['challenge', 'never comes', { challenge: lostAnswer }, 'Failed to fetch', false],
  ['challenge', 'is neither final nor a challenge', { challenge: () => jsonReply(200, { status: 'unknown' }) }, REFUSED, false],
  ['passkey prompt', 'never comes', { credential: () => { throw new Error('the prompt was dismissed'); } },
    'the prompt was dismissed', false],
]) {
  test(`a revocation whose ${step} answer ${name} shows "${text}"`, async () => {
    const page = signedPage(answers);
    const button = page.byId['revoke-btn'];
    await button.listeners.click[0]({ isTrusted: true });
    assert.equal(page.byId['revoke-result'].textContent, text);
    assert.equal(button.disabled, disabled);
    assert.equal(page.credentialCalls.length, step === 'challenge' ? 0 : 1);
    assert.equal(page.fetches.some(({ url }) => url.endsWith('/revoke')), step === 'revoke');
  });
}

for (const [status, message] of FINAL_ANSWERS) {
  test(`a challenge that answers ${status} ends the page without a passkey prompt`, async () => {
    const page = signedPage({ challenge: () => jsonReply(200, { status, message }) });
    await page.byId['revoke-btn'].listeners.click[0]({ isTrusted: true });
    assert.equal(page.byId['revoke-result'].textContent, message);
    assert.deepEqual(openElements(page), []);
    assert.equal(page.credentialCalls.length, 0);
    assert.deepEqual(page.fetches.map(({ url }) => url), ['/approval/nonce/challenge']);
  });
}

test('a block whose passkey prompt is signed after the page has its final answer is not sent', async () => {
  const prompt = deferred();
  const page = signedPage({ credential: () => prompt.promise });
  const block = page.byId['revoke-btn'].listeners.click[0]({ isTrusted: true });
  await settle();
  assert.equal(page.credentialCalls.length, 1);
  page.context.stellarAgentApproval.finish();
  prompt.resolve(CREDENTIAL);
  await block;
  assert.deepEqual(page.fetches.map(({ url }) => url), ['/approval/nonce/challenge']);
  assert.equal(page.byId['revoke-result'].textContent, '');
});

// The answers of a block that finds the request closed.
const CLOSED_STATUSES = ['already_resolved', 'expired', 'not_found', 'revoked'];

for (const [name, answer, text, ends] of [
  ['a block', { view: { state: 'revoked' }, message: BLOCKED_MESSAGE }, BLOCKED_MESSAGE, true],
  ['a block of a closed record', { view: { state: 'expired' }, message: CLOSED_MESSAGE }, CLOSED_MESSAGE, true],
  ...FINAL_ANSWERS.filter(([status]) => CLOSED_STATUSES.includes(status)).map(([status, message]) =>
    [`a block that finds ${status}`, { status, message }, message, true]),
  ['an answer without a view', { status: 'unknown' }, REFUSED, false],
  ['a refused block', { error: 'store_busy', message: 'Try again.' }, 'Try again.', false],
]) {
  test(`${name} shows "${text}" and ${ends ? 'ends' : 'keeps'} the page`, async () => {
    const page = browser({
      islands: { 'revoke-data': { nonce: 'nonce', csrf: 'csrf', storageKey: 'proof-key' } },
      elements: ['revoke-result', 'execution-minutes', ...OPEN_REQUEST_ELEMENTS],
      reply: () => jsonReply(answer.error ? 409 : 200, answer)
    });
    page.run('./app_shared.js');
    page.run('./revoke.js');
    await page.byId['revoke-btn'].listeners.click[0]({ isTrusted: true });
    assert.equal(page.byId['revoke-result'].textContent, text);
    assert.deepEqual(openElements(page), ends ? [] : OPEN_REQUEST_ELEMENTS);
    assert.equal('execution-minutes' in page.byId, !ends);
    if (!ends) { assert.equal(page.byId['revoke-btn'].disabled, false); }
  });
}
