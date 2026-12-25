(function () {
    'use strict';

    // A page fragment loaded by AJAX brings the script again: only fill its new fields
    if (window._uiT) { window._uiT(); return; }

    const tag = document.currentScript;
    const scriptStart = Date.now();
    const origFetch = window.fetch;
    const origSubmit = HTMLFormElement.prototype.submit;
    const origXhrOpen = XMLHttpRequest.prototype.open;
    const origXhrSend = XMLHttpRequest.prototype.send;
    const origXhrAbort = XMLHttpRequest.prototype.abort;
    const origSetHeader = XMLHttpRequest.prototype.setRequestHeader;
    const subtle = window.crypto.subtle;

    const b64ToBytes = (b64) => Uint8Array.from(atob(b64), c => c.charCodeAt(0));
    const bytesToB64 = (buf) => {
        const bytes = new Uint8Array(buf);
        let bin = '';
        for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
        return btoa(bin);
    };
    const text = (s) => new TextEncoder().encode(s);
    const isSameOrigin = (url) => {
        try { return new URL(url, document.baseURI).origin === location.origin; } catch (_) { return false; }
    };

    // ---- Session key store. All tabs share one key; scripts can use it but cannot read its bytes.
    const db = new Promise((resolve, reject) => {
        const req = indexedDB.open('ui_t', 1);
        req.onupgradeneeded = () => req.result.createObjectStore('k');
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => reject(req.error);
    });
    db.catch(() => { });
    const inStore = async (mode, action) => {
        const store = (await db).transaction('k', mode).objectStore('k');
        return new Promise((resolve, reject) => {
            const req = action(store);
            req.onsuccess = () => resolve(req.result);
            req.onerror = () => reject(req.error);
        });
    };
    let ownKey = null;      // Used when the browser offers no storage: this tab then keeps its own key
    let isShared = true;
    async function loadKey() {
        try { return await inStore('readonly', s => s.get('s')) || null; } catch (_) { isShared = false; return ownKey; }
    }
    async function saveKey(record) {
        ownKey = record;
        try { await inStore('readwrite', s => s.put(record, 's')); } catch (_) { isShared = false; }
    }

    // ---- Handshake
    let clockOffset = 0;    // Server time minus browser time, so a wrong PC clock does no harm
    let checkedAt = 0;      // When the server last confirmed the key
    let connecting = null;
    const bootUrl = location.pathname + '?si=1';

    async function connect() {
        const g = await askServer({});
        clockOffset = g.t0 * 1000 - Date.now();

        const known = await loadKey();
        if (known && known.id === g.i0 && g.e0 > 120) { checkedAt = Date.now(); return; }

        let pub = b64ToBytes(g.r0);
        if (g.f0) { const mask = b64ToBytes(g.m0); pub = pub.map((v, i) => v ^ mask[i % mask.length]); }
        const rsa = await subtle.importKey('spki', pub, { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['encrypt']);

        // Session key + the server's random value + the server's time
        const raw = window.crypto.getRandomValues(new Uint8Array(g.kb / 8));
        const message = new Uint8Array(raw.length + 24);
        message.set(raw, 0);
        message.set(b64ToBytes(g.c0), raw.length);
        new DataView(message.buffer).setBigUint64(raw.length + 16, BigInt(g.t0));
        const k0 = bytesToB64(await subtle.encrypt({ name: 'RSA-OAEP' }, rsa, message));

        const reply = await askServer({ method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ k0: k0 }) });
        const key = await subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
        raw.fill(0);
        message.fill(0);
        await saveKey({ id: reply.i0, key: key });
        checkedAt = Date.now();
    }

    async function askServer(options) {
        const r = await origFetch.call(window, bootUrl, Object.assign({ credentials: 'same-origin', cache: 'no-store' }, options));
        if (!r.ok) throw new Error('Handshake failed: ' + r.status);
        return r.json();
    }

    // One tab at a time, so two tabs never replace each other's key
    function reconnect() {
        if (!connecting) {
            const locks = navigator.locks;
            connecting = (locks ? locks.request('ui_t', connect) : connect()).finally(() => { connecting = null; });
        }
        return connecting;
    }

    const ready = (async function () {
        const known = await loadKey();
        if (tag && tag.dataset.i && known && known.id === tag.dataset.i) {
            clockOffset = tag.dataset.t * 1000 - scriptStart;
            checkedAt = Date.now();
        } else {
            await reconnect();
        }
        await fillFields();
    })();
    let isReady = false;
    const settled = ready.catch(err => { console.error('Handshake:', err); showNotice(); }).then(() => { isReady = true; });

    // SHOW_JAVASCRIPT_NOTICE: the same notice as PHP's <noscript> text, for browsers that run JavaScript but cannot encrypt
    let notice = null;
    function showNotice() {
        if (notice || !tag || tag.dataset.n !== '1' || !document.querySelector('form, input[data-ui-v]')) return;
        notice = document.createElement('div');
        notice.setAttribute('role', 'alert');
        notice.style.cssText = 'margin:0 0 12px;padding:12px 16px;background:#b91c1c;color:#fff;font:bold 16px/1.4 sans-serif';
        notice.textContent = 'Encryption could not be started, so forms on this page cannot be sent and some fields may be shown empty. ' + (subtle
            ? 'Please check your connection and reload the page.'
            : window.isSecureContext ? 'This browser does not support it. Please use a current version of Chrome, Edge, Firefox or Safari.'
                : 'This page must be opened over HTTPS.');
        document.body.prepend(notice);
    }
    function hideNotice() {
        if (notice) notice.remove();
        notice = null;
    }

    /** The key to send with. Asks the server first when the session may have ended since the last check. */
    async function sendingKey() {
        await settled;
        if (!isShared || Date.now() - checkedAt > 60000) await reconnect();
        const record = await loadKey();
        if (!record) throw new Error('No session key');
        hideNotice();
        return record.key;
    }

    // ---- Encryption. 'c2s' and 's2c' keep a request from being passed off as a response.
    async function encryptPayload(data, isGetForm) {
        const key = await sendingKey();
        const iv = window.crypto.getRandomValues(new Uint8Array(12));
        const inner = JSON.stringify(Object.assign({ t: Math.round((Date.now() + clockOffset) / 1000), d: data }, isGetForm ? { g: 1 } : {}));
        const out = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv: iv, tagLength: 128, additionalData: text('c2s') }, key, text(inner)));
        return btoa(JSON.stringify({
            n0: bytesToB64(iv),
            t0: bytesToB64(out.slice(out.length - 16)),
            d0: bytesToB64(out.slice(0, out.length - 16))
        }));
    }

    async function decryptPayload(b64Env) {
        const record = await loadKey();
        if (!record) throw new Error('No session key');
        const env = JSON.parse(atob(b64Env));
        const ct = b64ToBytes(env.d0);
        const mac = b64ToBytes(env.t0);
        const joined = new Uint8Array(ct.length + mac.length);
        joined.set(ct, 0);
        joined.set(mac, ct.length);
        const plain = await subtle.decrypt({ name: 'AES-GCM', iv: b64ToBytes(env.n0), tagLength: 128, additionalData: text('s2c') }, record.key, joined);
        return new TextDecoder().decode(plain);
    }

    /** Puts protected values into their fields. If the server had to leave them empty, loads the page once more. */
    async function fillFields() {
        let isEmpty = false;
        for (const el of document.querySelectorAll('input[data-ui-v]')) {
            try {
                const value = await decryptPayload(el.getAttribute('data-ui-v'));
                if (el.value === '') el.value = value;
                el.removeAttribute('data-ui-v');
            } catch (_) {
                isEmpty = true;
            }
        }
        if (!isEmpty) {
            sessionStorage.removeItem('ui_r');
        } else if (tag && tag.dataset.g === '1' && sessionStorage.getItem('ui_r') !== location.href) {
            sessionStorage.setItem('ui_r', location.href); // Once only, so blocked cookies cannot cause a loop
            location.reload();
        }
    }
    window._uiT = () => { settled.then(fillFields).catch(err => console.error(err)); };

    // ---- 1. HTML forms: nothing is sent before the handshake is complete
    const submitting = new WeakSet();
    // Attributes, because a field named "method" or "action" hides the form property
    const methodOf = (form) => {
        const method = (form.getAttribute('method') || '').toLowerCase();
        return method === 'post' || method === 'dialog' ? method : 'get';
    };
    const getAsPost = !!tag && tag.dataset.p === '1'; // CRYPTO_GET_FORMS_AS_POST
    const isProtected = (form) => {
        if (!isSameOrigin(form.getAttribute('action') || location.href)) return false;
        const method = methodOf(form);
        if (method === 'post' || (method === 'get' && getAsPost)) return true;
        // A GET form is encrypted only if PHP marked one of its fields as protected; other search URLs stay readable
        return method === 'get' && Array.from(document.querySelectorAll('input[data-ui-p]')).some(el => el.form === form);
    };

    document.addEventListener('submit', function (e) {
        if (!(e.target instanceof HTMLFormElement) || !isProtected(e.target)) return;
        e.preventDefault();
        sendForm(e.target, e.submitter);
    }, true);

    HTMLFormElement.prototype.submit = function () {
        if (isProtected(this)) sendForm(this, null); else origSubmit.call(this);
    };

    // The browser reads these attributes while submit() runs, so they can be put back right after
    function submitAsPost(form) {
        const url = new URL(form.getAttribute('action') || location.href, document.baseURI);
        url.search = ''; // A GET form replaces the query string of its action
        const changes = { action: url.href, method: 'post', enctype: 'application/x-www-form-urlencoded' };
        const before = Object.keys(changes).map(name => [name, form.getAttribute(name)]);
        Object.keys(changes).forEach(name => form.setAttribute(name, changes[name]));
        try {
            origSubmit.call(form);
        } finally {
            before.forEach(([name, value]) => { if (value === null) form.removeAttribute(name); else form.setAttribute(name, value); });
        }
    }

    async function sendForm(form, submitter) {
        if (submitting.has(form)) return; // Double click while the first submission is being encrypted
        submitting.add(form);
        try {
            // The browser's own field list: keeps repeated names, multi-selects and the clicked button
            const fields = new URLSearchParams();
            const isGet = methodOf(form) === 'get';
            new FormData(form, submitter).forEach((value, name) => {
                if (typeof value === 'string') fields.append(name, value);
                else if (isGet) fields.append(name, value.name); // As the browser does: a GET form sends only the file name
            });
            const b64Env = await encryptPayload(fields.toString(), isGet && getAsPost);

            // Replace every text field with _p in the outgoing request; files are sent as they are
            form.addEventListener('formdata', function (ev) {
                const names = new Set();
                ev.formData.forEach((value, name) => { if (isGet || typeof value === 'string') names.add(name); });
                names.forEach(name => {
                    const files = isGet ? [] : ev.formData.getAll(name).filter(v => typeof v !== 'string');
                    ev.formData.delete(name);
                    files.forEach(file => ev.formData.append(name, file));
                });
                ev.formData.set('_p', b64Env);
            }, { once: true });
            if (isGet && getAsPost) submitAsPost(form); else origSubmit.call(form);
        } catch (err) {
            console.error('Form was not sent:', err);
            window.alert('The form was not sent because the secure session could not be started. Please try again.');
        } finally {
            submitting.delete(form);
        }
    }

    // ---- 2. fetch()
    window.fetch = async function (input, init) {
        const isRequest = input instanceof Request;
        if (!isSameOrigin(isRequest ? input.url : String(input))) return origFetch.apply(this, arguments);
        await settled;

        const opts = Object.assign({}, init);
        const method = (opts.method || (isRequest && input.method) || 'GET').toUpperCase();
        if (method === 'POST' && typeof opts.body === 'string') {
            const ct = new Headers(opts.headers || {}).get('Content-Type') || '';
            if (ct.indexOf('application/json') !== -1) {
                opts.body = JSON.stringify({ _p: await encryptPayload(JSON.parse(opts.body)) });
            }
        }

        const res = await origFetch.call(this, input, opts);
        // PHP encrypts only JSON responses. Reading anything else here would hold back images, downloads and live streams
        if ((res.headers.get('Content-Type') || '').toLowerCase().indexOf('application/json') === -1) return res;
        try {
            const json = await res.clone().json();
            if (json && json._p) {
                return new Response(await decryptPayload(json._p), { status: res.status, statusText: res.statusText, headers: res.headers });
            }
        } catch (_) { }
        return res;
    };

    // ---- 3. XMLHttpRequest (used by jQuery $.ajax / $.post)
    const FINAL_EVENTS = ['readystatechange', 'load', 'loadend'];

    function envelopeOf(xhr) {
        try {
            const json = xhr.responseType === 'json' ? xhr.response
                : (xhr.responseType === '' || xhr.responseType === 'text') ? JSON.parse(xhr.responseText) : null;
            return json && typeof json._p === 'string' ? json._p : null;
        } catch (_) { return null; }
    }

    // Runs before the page's own handlers: holds back the final events until the response is decrypted
    function onFinalEvent(e) {
        const xhr = this;
        if (xhr.readyState !== 4 || !e.isTrusted || !xhr._mwActive) return;
        if (xhr._mwHeld) { e.stopImmediatePropagation(); return; }
        if (e.type !== 'readystatechange') return;
        const env = envelopeOf(xhr);
        if (!env) return;

        e.stopImmediatePropagation();
        xhr._mwHeld = true;
        const run = xhr._mwRun;
        decryptPayload(env).then(plain => {
            if (run !== xhr._mwRun) return;
            Object.defineProperty(xhr, 'responseText', { value: plain, configurable: true });
            Object.defineProperty(xhr, 'response', { value: xhr.responseType === 'json' ? JSON.parse(plain) : plain, configurable: true });
        }).catch(err => console.error('Response could not be decrypted:', err)).then(() => {
            if (run !== xhr._mwRun) return;
            FINAL_EVENTS.forEach(type => xhr.dispatchEvent(type === 'readystatechange' ? new Event(type) : new ProgressEvent(type)));
        });
    }

    // Handlers run in the order they were added, so ours is added when the object is created.
    // open() adds it too, for objects created before this script ran; adding it twice has no effect.
    const holdFinalEvents = (xhr) => FINAL_EVENTS.forEach(type => xhr.addEventListener(type, onFinalEvent));
    const OrigXhr = window.XMLHttpRequest;
    window.XMLHttpRequest = class XMLHttpRequest extends OrigXhr {
        constructor() {
            super();
            holdFinalEvents(this);
        }
    };

    OrigXhr.prototype.open = function (method, url, isAsync) {
        this._mwRun = (this._mwRun || 0) + 1; // Cancels work left over from an earlier use of this object
        this._mwHeld = false;
        this._mwHeaders = {};
        this._mwMethod = String(method || 'GET').toUpperCase();
        // Synchronous requests cannot wait for a handshake or for Web Crypto, so they stay as they are
        this._mwActive = isSameOrigin(String(url)) && (arguments.length < 3 || !!isAsync);
        delete this.responseText;
        delete this.response;
        holdFinalEvents(this);
        return origXhrOpen.apply(this, arguments);
    };

    OrigXhr.prototype.setRequestHeader = function (k, v) {
        if (this._mwHeaders) this._mwHeaders[String(k).toLowerCase()] = String(v);
        return origSetHeader.apply(this, arguments);
    };

    OrigXhr.prototype.abort = function () {
        this._mwRun = (this._mwRun || 0) + 1;
        return origXhrAbort.apply(this, arguments);
    };

    OrigXhr.prototype.send = function (body) {
        const xhr = this;
        if (!xhr._mwActive) return origXhrSend.apply(xhr, arguments);

        const ct = xhr._mwHeaders['content-type'] || '';
        let prepare = null;
        if (xhr._mwMethod === 'POST' && typeof body === 'string') {
            if (ct.indexOf('application/json') !== -1) {
                prepare = async () => JSON.stringify({ _p: await encryptPayload(JSON.parse(body)) });
            } else if (ct.indexOf('application/x-www-form-urlencoded') !== -1) {
                prepare = async () => '_p=' + encodeURIComponent(await encryptPayload(body));
            }
        }
        if (!prepare && isReady) return origXhrSend.apply(xhr, arguments);

        const run = xhr._mwRun;
        (prepare ? prepare() : settled.then(() => body)).then(out => {
            if (run === xhr._mwRun) origXhrSend.call(xhr, out);
        }).catch(err => {
            console.error('Request was not sent:', err);
            if (run === xhr._mwRun) ['error', 'loadend'].forEach(type => xhr.dispatchEvent(new ProgressEvent(type)));
        });
    };
})();
