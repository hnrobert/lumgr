// Browser side of the WebAuthn (passkey) ceremonies in lumgr.
// The server speaks base64url strings; the browser speaks ArrayBuffers.
(function () {
  function b64urlToBuf(value) {
    const bin = atob(value.replace(/-/g, '+').replace(/_/g, '/'));
    const buf = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
    return buf.buffer;
  }

  function bufToB64url(buf) {
    const bytes = new Uint8Array(buf);
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  async function postJSON(url, body) {
    let res;
    try {
      res = await fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body || {}),
      });
    } catch (e) {
      throw new Error('Network error.');
    }
    let data = {};
    try {
      data = await res.json();
    } catch (e) {
      data = {};
    }
    if (!res.ok) throw new Error(data.error || ('Request failed (HTTP ' + res.status + ').'));
    return data;
  }

  function prepare(options) {
    const o = Object.assign({}, options);
    o.challenge = b64urlToBuf(options.challenge);
    if (options.user && options.user.id) {
      o.user = Object.assign({}, options.user, { id: b64urlToBuf(options.user.id) });
    }
    if (Array.isArray(options.allowCredentials)) {
      o.allowCredentials = options.allowCredentials.map(function (c) {
        return Object.assign({}, c, { id: b64urlToBuf(c.id) });
      });
    }
    return o;
  }

  function stringifyAssertion(cred) {
    const r = cred.response;
    return {
      id: cred.id,
      rawId: bufToB64url(cred.rawId),
      type: cred.type,
      response: {
        clientDataJSON: bufToB64url(r.clientDataJSON),
        authenticatorData: bufToB64url(r.authenticatorData),
        signature: bufToB64url(r.signature),
        userHandle: r.userHandle ? bufToB64url(r.userHandle) : null,
      },
    };
  }

  if (!window.lumgrPasskey) window.lumgrPasskey = {};

  // Register a new passkey for the signed-in user.
  window.lumgrPasskey.create = async function (beginURL, finishURL, body) {
    if (!window.PublicKeyCredential || !navigator.credentials) {
      throw new Error('This browser does not support passkeys.');
    }
    const data = await postJSON(beginURL, body);
    const cred = await navigator.credentials.create({ publicKey: prepare(data.publicKey) });
    const transports = cred.response.getTransports ? cred.response.getTransports() : [];
    return postJSON(finishURL, {
      id: cred.id,
      rawId: bufToB64url(cred.rawId),
      type: cred.type,
      response: {
        attestationObject: bufToB64url(cred.response.attestationObject),
        clientDataJSON: bufToB64url(cred.response.clientDataJSON),
        transports: transports,
      },
    });
  };

  // Sign in with a passkey.
  window.lumgrPasskey.get = async function (beginURL, finishURL, body) {
    if (!window.PublicKeyCredential || !navigator.credentials) {
      throw new Error('This browser does not support passkeys.');
    }
    const data = await postJSON(beginURL, body);
    const cred = await navigator.credentials.get({ publicKey: prepare(data.publicKey) });
    return postJSON(finishURL, stringifyAssertion(cred));
  };

  // report shows a ceremony error next to the button that started it.
  window.lumgrPasskey.report = function (el, err) {
    if (!el) return;
    el.textContent = (err && err.message) ? err.message : 'Passkey operation failed.';
    el.className = 'flash err';
    el.hidden = false;
  };

  window.lumgrPasskey.supported = function () {
    return !!(window.PublicKeyCredential && navigator.credentials && window.isSecureContext);
  };
})();
