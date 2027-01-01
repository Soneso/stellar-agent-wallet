// Blocks the request that the data island names: it revokes the durable record.
// At a signed origin the revocation carries a fresh passkey assertion.
//
// Once the server answers that the request is blocked or no longer open, the page
// is finished: every button goes, and only the answer stays.
//
// A revocation whose answer is lost may be recorded, so the button stays
// disabled until a reload. Every other failure enables it again.
(function () {
  'use strict';
  var data = JSON.parse(document.getElementById('revoke-data').textContent);
  var button = document.getElementById('revoke-btn');
  var result = document.getElementById('revoke-result');
  var busy = false;
  var lost = false;
  var shared = stellarAgentApproval;
  var decode = shared.b64urlDecode;
  var encode = shared.b64urlEncode;
  var REFUSED = 'The revocation request is refused.';
  // On a finished page it sends nothing and drops the answer.
  async function post(action, body) {
    shared.requireOpen();
    var headers = { 'Content-Type': 'application/json', 'X-Stellar-Approval-CSRF': data.csrf };
    if (!data.signed_origin) {
      headers['X-Session-Proof'] = window.sessionStorage.getItem(data.storageKey) || '';
    }
    var reply;
    try {
      reply = await shared.readReply(
        await fetch('/approval/' + encodeURIComponent(data.nonce) + '/' + action, {
          method: 'POST', credentials: 'same-origin', headers: headers, body: JSON.stringify(body)
        }));
    } catch (error) {
      if (action !== 'revoke') { throw error; }
      lost = true;
      throw new Error(shared.NO_ANSWER, { cause: error });
    }
    shared.requireOpen();
    if (!reply.data) { throw new Error('The revocation request is refused: HTTP ' + reply.status); }
    if (!reply.ok || reply.data.error) {
      throw new Error(reply.data.message || REFUSED);
    }
    return reply.data;
  }
  function end(reply) {
    result.textContent = reply.message;
    shared.finish(reply.status);
  }
  button.addEventListener('click', async function (event) {
    if (!event.isTrusted || busy || button.disabled) { return; }
    busy = true;
    button.disabled = true;
    try {
      var body = {};
      if (data.signed_origin) {
        var options = await post('challenge', { consent_view_digest: data.consent_view_digest });
        if (shared.isFinal(options)) { end(options); return; }
        if (typeof options.challenge !== 'string') { throw new Error(REFUSED); }
        var credential = await navigator.credentials.get({ publicKey: {
          challenge: decode(options.challenge), rpId: options.rp_id,
          allowCredentials: options.allow_credentials.map(function (id) { return { type: 'public-key', id: decode(id) }; }),
          userVerification: 'required', timeout: options.timeout_ms
        } });
        if (!credential) { throw new Error('A fresh passkey assertion is required.'); }
        body = {
          request_id: options.request_id, credential_id_b64url: encode(credential.rawId),
          authenticator_data_b64url: encode(credential.response.authenticatorData),
          client_data_json_b64url: encode(credential.response.clientDataJSON),
          signature_der_b64url: encode(credential.response.signature)
        };
      }
      var reply = await post('revoke', body);
      if (!reply.view && !shared.isFinal(reply)) { throw new Error(REFUSED); }
      end(reply);
    } catch (error) {
      if (shared.isFinished()) { return; }
      result.textContent = error.message || 'The revocation request cannot complete. Reload the page.';
      button.disabled = lost;
    } finally {
      busy = false;
    }
  });
}());
