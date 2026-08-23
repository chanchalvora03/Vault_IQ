function toggleField(id, button) {
    const input = document.getElementById(id);
    if (!input) return;
    if (input.type === 'password') { input.type = 'text'; button.innerText = 'Hide'; }
    else { input.type = 'password'; button.innerText = 'Show'; }
}

async function revealPassword(id, button) {
    const master = prompt('Re-enter your VaultIQ master password to reveal this credential:');
    if (!master) return;
    const csrf = document.querySelector('input[name="csrf_token"]')?.value || '';
    if (!csrf) { status.textContent = 'Security token is missing. Refresh the page and try again.'; return; }
    const body = new URLSearchParams({master_password: master, csrf_token: csrf});
    const response = await fetch('/reveal/' + id, {method: 'POST', headers: {'Content-Type': 'application/x-www-form-urlencoded'}, body});
    const data = await response.json();
    if (!data.ok) { alert(data.error || 'Unable to reveal password.'); return; }
    await navigator.clipboard.writeText(data.password);
    button.innerText = 'Copied';
    setTimeout(() => button.innerText = 'Reveal', 1500);
    alert('Password copied to clipboard.');
}

function base64urlToBytes(value) {
    const pad = '='.repeat((4 - value.length % 4) % 4);
    const base64 = (value + pad).replace(/-/g, '+').replace(/_/g, '/');
    const raw = atob(base64);
    return Uint8Array.from(raw, c => c.charCodeAt(0));
}

function bytesToBase64url(buffer) {
    const bytes = new Uint8Array(buffer);
    let binary = '';
    bytes.forEach(b => binary += String.fromCharCode(b));
    return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function registrationOptionsForBrowser(options) {
    options.challenge = base64urlToBytes(options.challenge);
    options.user.id = base64urlToBytes(options.user.id);
    if (options.excludeCredentials) {
        options.excludeCredentials = options.excludeCredentials.map(c => ({...c, id: base64urlToBytes(c.id)}));
    }
    return options;
}

function authenticationOptionsForBrowser(options) {
    options.challenge = base64urlToBytes(options.challenge);
    if (options.allowCredentials) {
        options.allowCredentials = options.allowCredentials.map(c => ({...c, id: base64urlToBytes(c.id)}));
    }
    return options;
}

function credentialToJSON(credential) {
    const response = credential.response;

    const result = {
        id: credential.id,
        rawId: bytesToBase64url(credential.rawId),
        type: credential.type,
        response: {
            clientDataJSON: bytesToBase64url(response.clientDataJSON)
        },
        authenticatorAttachment: credential.authenticatorAttachment,
        clientExtensionResults: credential.getClientExtensionResults()
    };

    // Registration response
    if (response.attestationObject) {
        result.response.attestationObject =
            bytesToBase64url(response.attestationObject);
    }

    // Authentication response
    if (response.authenticatorData) {
        result.response.authenticatorData =
            bytesToBase64url(response.authenticatorData);
    }

    if (response.signature) {
        result.response.signature =
            bytesToBase64url(response.signature);
    }

    if (response.userHandle) {
        result.response.userHandle =
            bytesToBase64url(response.userHandle);
    }

    return result;
}

async function registerPasskey() {
    const status = document.getElementById('passkeyStatus');
    const csrf = document.querySelector('input[name="csrf_token"]')?.value || '';
    if (!window.PublicKeyCredential || !navigator.credentials) {
        status.textContent = 'This browser does not support passkeys.';
        return;
    }
    try {
        status.textContent = 'Waiting for Windows Hello...';
        const r = await fetch('/passkey/register/options', {
            method: 'POST',
            headers: {'Content-Type': 'application/x-www-form-urlencoded', 'X-CSRFToken': csrf},
            body: new URLSearchParams({csrf_token: csrf})
        });
        const options = await r.json();
        if (!r.ok || options.ok === false) throw new Error(options.error || 'Unable to start passkey registration.');
        const credential = await navigator.credentials.create({publicKey: registrationOptionsForBrowser(options)});
        if (!credential) throw new Error('No credential was created.');
        const verify = await fetch('/passkey/register/verify', {
            method: 'POST',
            headers: {'Content-Type': 'application/json', 'X-CSRFToken': csrf},
            body: JSON.stringify(credentialToJSON(credential))
        });
        const result = await verify.json();
        if (!verify.ok || !result.ok) throw new Error(result.error || 'Passkey registration failed.');
        status.textContent = 'Windows Hello fingerprint registered successfully. Opening your vault...';
        setTimeout(() => { window.location = result.redirect || '/dashboard'; }, 900);
    } catch (e) {
        status.textContent = 'Windows Hello registration was cancelled or unavailable: ' + e.message;
    }
}

async function loginWithPasskey() {
    const status = document.getElementById('passkeyStatus');
    const csrf = document.querySelector('input[name="csrf_token"]')?.value || '';
    if (!csrf) { status.textContent = 'Security token is missing. Refresh the page and try again.'; return; }
    if (!window.PublicKeyCredential || !navigator.credentials) {
        status.textContent = 'This browser does not support passkeys.';
        return;
    }
    try {
        status.textContent = 'Waiting for Windows Hello...';
        const r = await fetch('/passkey/auth/options', {
            method: 'POST',
            headers: {'X-CSRFToken': csrf}
        });
        const options = await r.json();
        if (!r.ok || options.ok === false) throw new Error(options.error || 'Unable to start passkey authentication.');
        const credential = await navigator.credentials.get({publicKey: authenticationOptionsForBrowser(options)});
        if (!credential) throw new Error('No credential was returned.');
        const verify = await fetch('/passkey/auth/verify', {
            method: 'POST',
            headers: {'Content-Type': 'application/json', 'X-CSRFToken': csrf},
            body: JSON.stringify(credentialToJSON(credential))
        });
        const result = await verify.json();
        if (!verify.ok || !result.ok) throw new Error(result.error || 'Passkey authentication failed.');
        window.location = result.redirect;
    } catch (e) {
        status.textContent = 'Windows Hello authentication was cancelled or unavailable: ' + e.message;
    }
}
