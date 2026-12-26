// Runs the passkey ceremonies of the protected consent page.
//
// /static/app-shared.js loads first and renders the decision results, so they
// look the same as on the standard detail page.
//
// On load the script refreshes the timestamps and wires the buttons. A ceremony
// starts only on a trusted click. In the inbox the server records the consent;
// in the ceremony of a command the command records it.
//
// At a signed origin the texts name no command, because the reader may not have
// one at hand. A rejection there needs its own assertion; the loopback inbox
// posts it alone.

(function () {
  'use strict';
  var shared = stellarAgentApproval;
  var UNAVAILABLE = 'The consent request cannot complete. Reload the page.';
  var data = JSON.parse(document.getElementById('presence-data').textContent);
  var inbox = data.mode === 'inbox';
  var signedOrigin = data.signed_origin === true;
  var SESSION_ENDED = signedOrigin
    ? 'The consent session has ended. Sign in again.'
    : 'The consent session has ended. Restart the command for a new link.';
  var approve = document.getElementById('presence-approve');
  var cancel = document.getElementById('presence-cancel');
  var reject = document.getElementById('presence-reject');
  var result = document.getElementById('presence-result');
  var busy = false;
  var done = false;
  // Ends the decisions of this page after a final outcome or a canceled one-shot
  // ceremony. The revoke button is not among them; /static/revoke.js owns it.
  function finish() {
    done = true;
    [approve, cancel, reject].forEach(function (button) {
      if (button) { button.disabled = true; }
    });
  }
  shared.refreshTimestamps();
  setInterval(shared.refreshTimestamps, shared.TIMESTAMP_REFRESH_MS);
  var decode = shared.b64urlDecode;
  var encode = shared.b64urlEncode;
  function SessionEnded() {}
  // Rejects with SessionEnded for a complete body that is not JSON, because an
  // ended session answers with a bare 404. An inbox decision rejects with
  // NO_ANSWER when its answer is lost or a success is not JSON. The page of a
  // command does not, because the command reports the outcome.
  async function send(action, body) {
    var request = {
      method: 'POST', credentials: 'same-origin', headers: {
        'Content-Type': 'application/json', 'X-Stellar-Approval-CSRF': data.csrf,
        'X-Session-Proof': window.sessionStorage.getItem(data.storageKey) || ''
      }, body: JSON.stringify(body)
    };
    var reply;
    try {
      reply = await shared.readReply(
        await fetch('/approval/' + encodeURIComponent(data.nonce) + '/' + action, request));
    } catch (error) {
      if (inbox && (action === 'assertion' || action === 'reject')) {
        throw new Error(shared.NO_ANSWER, { cause: error });
      }
      throw error.name === 'SyntaxError' ? new SessionEnded() : error;
    }
    if (!reply.data) { throw new SessionEnded(); }
    return reply;
  }
  async function post(action, body) {
    var reply = await send(action, body);
    if (!reply.ok) {
      throw new Error(typeof reply.data.message === 'string' ? reply.data.message : UNAVAILABLE);
    }
    if (['expired', 'already_resolved', 'not_found', 'rejected'].indexOf(reply.data.status) !== -1) {
      finish();
    }
    return reply.data;
  }
  function failed(error) {
    result.className = 'result refused';
    result.textContent = error instanceof SessionEnded ? SESSION_ENDED : error.message;
  }
  async function end(reason) {
    await post('cancel', { reason: reason });
    if (!inbox) { finish(); }
    result.className = 'result refused';
    result.textContent = reason === 'browser_unavailable'
      ? 'Protected consent requires a browser with WebAuthn user verification; no approval is recorded.'
      : 'Protected consent is canceled; no approval is recorded.';
  }
  // Gets a challenge for the shown consent view and a user-verified assertion
  // over it. Resolves to the raw response to post, or to null when the result
  // already shows why there is none.
  async function ceremony() {
    if (!window.isSecureContext || !window.PublicKeyCredential || !navigator.credentials || !navigator.credentials.get) {
      await end('browser_unavailable'); return null;
    }
    var options = await post('challenge', { consent_view_digest: data.consent_view_digest });
    if (typeof options.challenge !== 'string' || typeof options.rp_id !== 'string') {
      shared.renderRefusal(result, options, UNAVAILABLE); return null;
    }
    var credential;
    try {
      credential = await navigator.credentials.get({ publicKey: {
        challenge: decode(options.challenge), rpId: options.rp_id,
        allowCredentials: options.allow_credentials.map(function (id) { return { type: 'public-key', id: decode(id) }; }),
        userVerification: 'required', timeout: options.timeout_ms
      } });
    } catch (error) {
      await end(error && error.name === 'NotAllowedError' ? 'authenticator_canceled' : 'browser_unavailable');
      return null;
    }
    if (!credential) { await end('authenticator_canceled'); return null; }
    return {
      request_id: options.request_id, credential_id_b64url: encode(credential.rawId),
      authenticator_data_b64url: encode(credential.response.authenticatorData),
      client_data_json_b64url: encode(credential.response.clientDataJSON),
      signature_der_b64url: encode(credential.response.signature)
    };
  }
  approve.addEventListener('click', async function (event) {
    if (!event.isTrusted || busy || done) { return; }
    busy = true;
    approve.disabled = true;
    try {
      var signed = await ceremony();
      if (!signed) { return; }
      var response = await post('assertion', signed);
      if (inbox) {
        shared.renderResult(result, response);
        if (response.status === 'attested' || response.status === 'grant_active') { finish(); }
      } else if (response.status === 'presence_verified') {
        result.className = 'result';
        result.textContent = signedOrigin
          ? 'Presence verified. You can close this page.'
          : 'Presence verified. Check the command result.';
        finish();
      } else {
        shared.renderRefusal(result, response, UNAVAILABLE);
      }
    } catch (error) {
      failed(error);
    } finally {
      busy = false;
      approve.disabled = done;
    }
  });
  if (cancel) {
    cancel.addEventListener('click', async function (event) {
      if (!event.isTrusted || busy || done) { return; }
      busy = true;
      cancel.disabled = true;
      try { await end('operator_cancel'); } catch (error) { failed(error); }
      finally {
        busy = false;
        cancel.disabled = done;
      }
    });
  }
  if (reject) {
    reject.addEventListener('click', async function (event) {
      if (!event.isTrusted || busy || done) { return; }
      busy = true;
      try {
        var body = {};
        if (signedOrigin) {
          body = await ceremony();
          if (!body) { return; }
        }
        var reply = await send('reject', body);
        if (reply.ok) {
          shared.renderResult(result, reply.data);
          finish();
        } else {
          shared.renderRefusal(result, reply.data, 'HTTP ' + reply.status);
        }
      } catch (error) {
        failed(error);
      } finally {
        busy = false;
      }
    });
  }
  // Every handler is wired; a driver waits for this marker before it clicks.
  document.documentElement.setAttribute('data-presence', 'ready');
}());
