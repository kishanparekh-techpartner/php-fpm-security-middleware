(function () {
    'use strict';

    const origFetch = window.fetch;
    const origXhrOpen = XMLHttpRequest.prototype.open;
    const origXhrSend = XMLHttpRequest.prototype.send;
    const origSetHeader = XMLHttpRequest.prototype.setRequestHeader;

    const b64ToBytes = (b64) => Uint8Array.from(atob(b64), c => c.charCodeAt(0));
    const bytesToB64 = (buf) => {
        const bytes = new Uint8Array(buf);
        let bin = '';
        for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
        return btoa(bin);
    };

    const _ready = (async function () {
        const r = await origFetch.call(window, location.pathname + '?si=1', { credentials: 'same-origin' });
        if (!r.ok) throw new Error('Bootstrap key fetch failed: ' + r.status);
        const g = await r.json();
        if (!g.r0 || !g.s0) throw new Error('Empty key material from ?si=1');

        const sBytes = b64ToBytes(g.s0);
        let p = b64ToBytes(g.r0);
        if (g.f0) p = p.map((v, i) => v ^ sBytes[i % sBytes.length]);

        const sub = window.crypto.subtle;
        const kRsa = await sub.importKey('spki', p.buffer, { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['encrypt']);
        const kSym = await sub.importKey('raw', sBytes.buffer, { name: 'AES-GCM' }, false, ['decrypt']);
        return { g, sub, kRsa, kSym };
    })();

    async function encryptPayload(obj) {
        const { sub, kRsa } = await _ready;
        const aesKey = await sub.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt']);
        const iv = window.crypto.getRandomValues(new Uint8Array(12));
        const encoded = new TextEncoder().encode(JSON.stringify(obj));

        const cipherBuf = await sub.encrypt({ name: 'AES-GCM', iv: iv, tagLength: 128 }, aesKey, encoded);
        const cipherBytes = new Uint8Array(cipherBuf);
        const ct = cipherBytes.slice(0, cipherBytes.length - 16);
        const tag = cipherBytes.slice(cipherBytes.length - 16);

        const rawAes = await sub.exportKey('raw', aesKey);
        const wrappedKey = await sub.encrypt({ name: 'RSA-OAEP' }, kRsa, rawAes);

        const envObj = {
            k0: bytesToB64(wrappedKey),
            n0: bytesToB64(iv),
            t0: bytesToB64(tag),
            d0: bytesToB64(ct)
        };
        return btoa(JSON.stringify(envObj));
    }

    async function decryptPayload(b64Env) {
        const { sub, kSym } = await _ready;
        const env = typeof b64Env === 'string' ? JSON.parse(atob(b64Env)) : b64Env;
        const iv = b64ToBytes(env.n0);
        const ct = b64ToBytes(env.d0 || env.c0);
        const tag = b64ToBytes(env.t0);
        const combined = new Uint8Array(ct.length + tag.length);
        combined.set(ct, 0);
        combined.set(tag, ct.length);

        const plainBuf = await sub.decrypt({ name: 'AES-GCM', iv: iv, tagLength: 128 }, kSym, combined);
        return new TextDecoder().decode(plainBuf);
    }

    // 1. Intercept HTML <form> submissions synchronously
    document.addEventListener('submit', async function (e) {
        const form = e.target;
        if (!form || form.dataset.mwEncrypted === '1') return;
        e.preventDefault();

        const data = {};
        const inputs = form.querySelectorAll('input, select, textarea');
        inputs.forEach(el => {
            if (!el.name || el.disabled || el.type === 'file' || el.type === 'submit' || el.type === 'button') return;
            if ((el.type === 'checkbox' || el.type === 'radio') && !el.checked) return;
            data[el.name] = el.value;
            el.disabled = true;
        });

        const b64Env = await encryptPayload(data);
        let hidden = form.querySelector('input[name="_p"]');
        if (!hidden) {
            hidden = document.createElement('input');
            hidden.type = 'hidden';
            hidden.name = '_p';
            form.appendChild(hidden);
        }
        hidden.value = b64Env;
        form.dataset.mwEncrypted = '1';
        form.submit();
    }, true);

    // 2. Intercept fetch()
    window.fetch = async function (input, init) {
        const url = typeof input === 'string' ? input : (input && input.url) || '';
        if (url.indexOf('?si=1') !== -1) return origFetch.apply(this, arguments);

        const opts = Object.assign({}, init);
        const method = (opts.method || (input && input.method) || 'GET').toUpperCase();
        if (method === 'POST' && typeof opts.body === 'string') {
            const hdrs = new Headers(opts.headers || {});
            const ct = hdrs.get('Content-Type') || '';
            if (ct.indexOf('application/json') !== -1) {
                const b64Env = await encryptPayload(JSON.parse(opts.body));
                opts.body = JSON.stringify({ _p: b64Env });
            }
        }

        const res = await origFetch.call(this, input, opts);
        const clone = res.clone();
        try {
            const json = await clone.json();
            if (json && json._p) {
                const decryptedText = await decryptPayload(json._p);
                return new Response(decryptedText, {
                    status: res.status,
                    statusText: res.statusText,
                    headers: res.headers
                });
            }
        } catch (_) { }
        return res;
    };

    // 3. Intercept XMLHttpRequest (used by jQuery $.ajax / $.post)
    XMLHttpRequest.prototype.open = function (method, url) {
        this._mwMethod = (method || 'GET').toUpperCase();
        this._mwUrl = url || '';
        this._mwHeaders = {};
        return origXhrOpen.apply(this, arguments);
    };

    XMLHttpRequest.prototype.setRequestHeader = function (k, v) {
        this._mwHeaders[k.toLowerCase()] = v;
        return origSetHeader.apply(this, arguments);
    };

    XMLHttpRequest.prototype.send = function (body) {
        const xhr = this;
        const wrapResponse = () => {
            const origOnReady = xhr.onreadystatechange;
            xhr.onreadystatechange = function () {
                if (xhr.readyState === 4 && xhr.responseText) {
                    try {
                        const parsed = JSON.parse(xhr.responseText);
                        if (parsed && parsed._p) {
                            decryptPayload(parsed._p).then(plain => {
                                Object.defineProperty(xhr, 'responseText', { value: plain });
                                Object.defineProperty(xhr, 'response', { value: plain });
                                if (origOnReady) origOnReady.apply(xhr, arguments);
                            });
                            return;
                        }
                    } catch (_) { }
                }
                if (origOnReady) origOnReady.apply(xhr, arguments);
            };
        };

        if (xhr._mwMethod === 'POST' && typeof body === 'string' && xhr._mwUrl.indexOf('?si=1') === -1) {
            const ct = xhr._mwHeaders['content-type'] || '';
            if (ct.indexOf('application/json') !== -1) {
                encryptPayload(JSON.parse(body)).then(b64Env => {
                    wrapResponse();
                    origXhrSend.call(xhr, JSON.stringify({ _p: b64Env }));
                });
                return;
            } else if (ct.indexOf('application/x-www-form-urlencoded') !== -1) {
                const params = Object.fromEntries(new URLSearchParams(body));
                encryptPayload(params).then(b64Env => {
                    wrapResponse();
                    origXhrSend.call(xhr, '_p=' + encodeURIComponent(b64Env));
                });
                return;
            }
        }

        wrapResponse();
        return origXhrSend.apply(this, arguments);
    };
})();
