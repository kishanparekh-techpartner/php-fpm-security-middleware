(async function () {
    const _0x1 = b => { const s = atob(b), u = new Uint8Array(s.length); for (let i = 0; i < s.length; i++) u[i] = s.charCodeAt(i); return u; };
    const _0x2 = u => { let s = ''; new Uint8Array(u).forEach(x => s += String.fromCharCode(x)); return btoa(s); };
    const _0x3 = s => atob(s);

    const origOpen = XMLHttpRequest.prototype.open;
    const origSend = XMLHttpRequest.prototype.send;
    const origSetHdr = XMLHttpRequest.prototype.setRequestHeader;
    const origFetch = window.fetch;

    const r = await origFetch.call(window, location.pathname + '?si=1', { credentials: 'same-origin' });
    if (!r.ok) return;
    const g = await r.json();
    const sBytes = _0x1(g.s0);
    let p = _0x1(g.r0);
    if (g.f0) p = p.map((v, i) => v ^ sBytes[i % sBytes.length]);

    const sub = crypto.subtle;
    const kRsa = await sub.importKey(_0x3('c3BraQ=='), p.buffer, { name: _0x3('UlNBLU9BRVA='), hash: _0x3('U0hBLTI1Ng==') }, false, [_0x3('ZW5jcnlwdA==')]);
    const kSym = await sub.importKey(_0x3('cmF3'), sBytes.buffer, { name: _0x3('QUVTLUdDTQ==') }, false, [_0x3('ZGVjcnlwdA==')]);

    async function _0x4(obj) {
        const k = await sub.generateKey({ name: _0x3('QUVTLUdDTQ=='), length: g.kb }, true, [_0x3('ZW5jcnlwdA==')]);
        const n0 = crypto.getRandomValues(new Uint8Array(g.ib));
        const enc = new Uint8Array(await sub.encrypt({ name: _0x3('QUVTLUdDTQ=='), iv: n0, tagLength: g.tb }, k, new TextEncoder().encode(JSON.stringify(obj))));
        const tLen = g.tb / 8;
        const k0 = await sub.encrypt({ name: _0x3('UlNBLU9BRVA=') }, kRsa, await sub.exportKey(_0x3('cmF3'), k));
        return btoa(JSON.stringify({ k0: _0x2(k0), n0: _0x2(n0), t0: _0x2(enc.slice(-tLen)), d0: _0x2(enc.slice(0, -tLen)) }));
    }

    async function _0x5(b64) {
        const e = JSON.parse(atob(b64)), c = _0x1(e.d0), t = _0x1(e.t0), m = new Uint8Array(c.length + t.length);
        m.set(c); m.set(t, c.length);
        return new TextDecoder().decode(await sub.decrypt({ name: _0x3('QUVTLUdDTQ=='), iv: _0x1(e.n0), tagLength: g.tb }, kSym, m));
    }

    for (const el of document.querySelectorAll('input[data-ui-v]')) {
        el.value = await _0x5(el.getAttribute('data-ui-v'));
        el.removeAttribute('data-ui-v');
    }

    document.addEventListener('submit', async e => {
        const f = e.target;
        if (!(f instanceof HTMLFormElement) || f.dataset.uiReady) return;
        e.preventDefault();
        const fd = new FormData(f), o = {};
        for (const [k, v] of fd.entries()) { if (!(v instanceof File)) o[k] = v; }
        const packed = await _0x4(o);
        f.querySelectorAll('input:not([type="file"]), select, textarea').forEach(el => { if (el.name) el.disabled = true; });
        const h = document.createElement('input');
        h.type = 'hidden'; h.name = '_p'; h.value = packed;
        f.appendChild(h);
        f.dataset.uiReady = '1';
        f.submit();
    }, true);

    window.fetch = async function (input, init = {}) {
        const hdrs = new Headers(init.headers || {});
        if (init.body && typeof init.body === 'string' && (hdrs.get('Content-Type') || '').includes('application/json')) {
            init = { ...init, body: JSON.stringify({ _p: await _0x4(JSON.parse(init.body)) }) };
        }
        const resp = await origFetch.call(this, input, init);
        if ((resp.headers.get('Content-Type') || '').includes('application/json')) {
            try {
                const j = await resp.clone().json();
                if (j && j._p) return new Response(await _0x5(j._p), { status: resp.status, statusText: resp.statusText, headers: resp.headers });
            } catch {}
        }
        return resp;
    };

    // Safe Same-Origin XHR / jQuery $.ajax Interceptor
    XMLHttpRequest.prototype.open = function (method, url, ...rest) {
        this._uiUrl = new URL(url, location.href);
        this._uiMethod = String(method || 'GET').toUpperCase();
        this._uiHdrs = {};
        return origOpen.call(this, method, url, ...rest);
    };
    XMLHttpRequest.prototype.setRequestHeader = function (k, v) {
        if (this._uiHdrs) this._uiHdrs[k.toLowerCase()] = v;
        return origSetHdr.call(this, k, v);
    };
    XMLHttpRequest.prototype.send = function (body) {
        const sameOrigin = this._uiUrl && this._uiUrl.origin === location.origin;
        if (!sameOrigin) return origSend.call(this, body);

        const patchResp = () => {
            if (this.readyState === 4 && this.status >= 200 && this.status < 300) {
                try {
                    const rawTxt = origTextGetter ? origTextGetter.call(this) : this.responseText;
                    const j = JSON.parse(rawTxt);
                    if (j && j._p) {
                        _0x5(j._p).then(dec => {
                            Object.defineProperty(this, 'responseText', { value: dec });
                            Object.defineProperty(this, 'response', { value: this.responseType === 'json' ? JSON.parse(dec) : dec });
                            if (typeof this._uiOnLoad === 'function') this._uiOnLoad();
                        });
                        return;
                    }
                } catch {}
            }
            if (typeof this._uiOnLoad === 'function') this._uiOnLoad();
        };
        const origTextGetter = Object.getOwnPropertyDescriptor(XMLHttpRequest.prototype, 'responseText')?.get;
        const userOnReady = this.onreadystatechange;
        this.onreadystatechange = function (...args) {
            if (this.readyState === 4) {
                try {
                    const j = JSON.parse(origTextGetter ? origTextGetter.call(this) : this.responseText);
                    if (j && j._p) {
                        _0x5(j._p).then(dec => {
                            Object.defineProperty(this, 'responseText', { value: dec });
                            Object.defineProperty(this, 'response', { value: this.responseType === 'json' ? JSON.parse(dec) : dec });
                            if (userOnReady) userOnReady.apply(this, args);
                            this.dispatchEvent(new Event('ui-decrypted'));
                        });
                        return;
                    }
                } catch {}
            }
            if (userOnReady) userOnReady.apply(this, args);
        };

        if (typeof body === 'string' && this._uiMethod === 'POST') {
            const ct = (this._uiHdrs['content-type'] || '').toLowerCase();
            if (ct.includes('application/json')) {
                _0x4(JSON.parse(body)).then(p => origSend.call(this, JSON.stringify({ _p: p })));
                return;
            }
            if (ct.includes('application/x-www-form-urlencoded') || ct === '') {
                const obj = Object.fromEntries(new URLSearchParams(body).entries());
                _0x4(obj).then(p => origSend.call(this, '_p=' + encodeURIComponent(p)));
                return;
            }
        }
        return origSend.call(this, body);
    };
})();
