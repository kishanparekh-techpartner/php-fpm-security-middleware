# CryptoMiddleware — Transparent Payload Encryption & Obfuscation Guide

## 1. Purpose & Architecture Overview
`CryptoMiddleware` is a zero-dependency PHP 8.0+ (`auto_prepend_file` + `ob_start`) and Web Crypto (`ui_telemetry.js`) layer designed to satisfy VAPT black-box (Burp Suite) and source-audit requirements without altering legacy `.php` application logic.

- **Inbound (`Request`):** Decrypts `application/x-www-form-urlencoded`, `multipart/form-data`, and `application/json` requests with the session's **AES-256-GCM** key, and populates `$_POST`, `$_REQUEST`, and `$GLOBALS['MW_JSON_BODY']` before legacy page code executes. **RSA-OAEP (SHA-256)** is used once per session, to receive that key from the browser.
- **Outbound (`Response`):** Encrypts sensitive `<input value="...">` fields in HTML responses (`data-ui-v`) and encrypts JSON response payloads (`{"_p": ...}`) using the same session key (`ui_s0`), then injects `ui_telemetry.js` with a dynamic CSP `nonce`.

---

## 2. End-to-End Operational Flow
1. **Handshake (Once per Session):**
   ```text
   Browser: GET <page>?si=1
   Server:  reply { r0: public key XOR m0, m0: random mask, c0: random value, t0: server time,
                    i0: ID of the current session key, e0: seconds it stays valid }
   Browser: S = new AES key
            POST <page>?si=1 { k0: RSA(public key, S + c0 + t0) }
   Server:  decrypt with the private key; reject with HTTP 400, and log why, if
              c0 is unknown or already used, t0 does not match it, or
              it is older than CRYPTO_HANDSHAKE_TOLERANCE seconds
            keep S and its creation time in the session
   ```
   - The session key never appears in readable form. The XOR mask is obfuscation only and is sent along.
   - `t0` is the server's own time, so a wrong clock on the PC does not matter.
   - All tabs share the key through IndexedDB. Scripts can use it but cannot read its bytes.
   - After `CRYPTO_SESSION_MAX_AGE` seconds the server drops the key and the browser makes a new one.
2. **Page Load:**
   - PHP replaces `<input name="..." value="secret">` for protected names (also `phone[]` or `phone[home]`) with `value="" data-ui-v="<b64_envelope>"`. `ui_telemetry.js` decrypts it and fills the field.
   - **Before the handshake, protected values are left out:** inputs are empty, and the same fields in JSON responses are empty strings. After the handshake the script reloads a GET page once, so that the values appear and empty fields are not saved over real data.
   - Protected values that a page prints as normal text are not covered.
3. **Sending (`Form` / `fetch` / `XMLHttpRequest`):**
   - Same-origin POST forms, including `form.submit()` calls, wait for the handshake. If it fails, nothing is sent and the user is told. GET forms are encrypted only if they contain a protected `<input>`, which PHP marks with `data-ui-p`; they are sent as `?_p=<base64_json>`. With `CRYPTO_GET_FORMS_AS_POST = true`, every same-site GET form is sent as a POST instead. The encrypted payload is marked (`g: 1`), and PHP restores the GET request from it. Forms to other sites are left alone.
   - If the server has not confirmed the key for 60 seconds, the script asks first, so a form left open past the end of a session still works.
   - The payload is encrypted with the session key and a new 12-byte IV (`n0`). For forms and jQuery URL-encoded requests it is the URL-encoded body the browser would have sent, so repeated fields and the clicked button are kept. All fields except files are replaced by a single field `_p=<base64_json>`. JSON bodies become `{"_p":"<base64_json>"}`.
4. **Backend Unpacking (`CryptoMiddleware::handleInbound`):**
   - The envelope must be canonical Base64 and hold exactly `n0`, `t0` and `d0` with the expected lengths. Anything else, including extra fields next to `_p`, gets a plain HTTP 400. The reason is written to the PHP error log.
   - With `CRYPTO_REJECT_REPLAY = true`, each request is accepted once and only within `CRYPTO_REQUEST_TOLERANCE` seconds.

**Limit:** this hides data from logs and from anyone who only reads traffic. Someone who changes traffic (Burp Suite replacing the public key) or controls the browser can still read it. That is an accepted limit of this design.

---

## 3. Obfuscation & Stealth Conventions (PHP & JS)

### A. Wire Protocol & DOM Attribute Naming
To avoid exposing cryptographic intent in Burp Suite HTTP history, URLs, or DOM inspection, all endpoints, files, and JSON keys use neutral telemetry-style identifiers:

| Cryptographic Role | Neutral Identifier | Location |
| :--- | :--- | :--- |
| Public Key Bootstrap Endpoint | `?si=1` | Query string (`CryptoMiddleware.php` / `ui_telemetry.js`) |
| Client Encryption Script | `ui_telemetry.js` | `<script src="ui_telemetry.js" nonce="...">` |
| Encrypted Form / JSON Envelope | `_p` | `POST` form field & JSON root key |
| Encrypted Input Value Attribute | `data-ui-v` | HTML `<input>` elements in outbound response |
| Wrapped Session Key | `k0` | `POST ?si=1` handshake body |
| 12-byte Random IV / Nonce | `n0` | Inside `_p` and `data-ui-v` envelopes |
| 16-byte GCM Authentication Tag | `t0` | Inside `_p` and `data-ui-v` envelopes |
| AES-256-GCM Ciphertext | `d0` | Inside `_p` and `data-ui-v` envelopes |
| Public Key Masking Flag & Mask | `f0`, `m0` | `?si=1` JSON response (`1` = XOR-masked) |
| Masked SPKI Public Key | `r0` | `?si=1` JSON response |
| Handshake Random Value & Server Time | `c0`, `t0` | `?si=1` JSON response |
| Session Key ID & Remaining Seconds | `i0`, `e0` | `?si=1` JSON response (`i0` also as `data-i` on the script tag) |

### B. PHP Conventions (`CryptoMiddleware.php`)
- **Session Key Naming:** Stored under `$_SESSION['ui_s0']` rather than descriptive names.
- **No Plaintext PEM on Wire:** `serveBootstrapInfo()` strips `-----BEGIN/END PUBLIC KEY-----` headers and XOR-masks the binary DER bytes when `CRYPTO_OBFUSCATE_PUBKEY` is `true`.
- **SAST-Clean RSA-OAEP-SHA256:** PHP 8.5 and later use `openssl_private_decrypt()` with its `digest_algo` argument. Older versions use `openssl pkeyutl -pkeyopt rsa_padding_mode:oaep -pkeyopt rsa_oaep_md:sha256` with `escapeshellarg()` so zero legacy `SHA-1` identifiers appear in PHP source code.

### C. JavaScript Conventions (`ui_telemetry.src.js` -> `ui_telemetry.js`)
- **Zero Descriptive Function Names:** Internal helpers use hex-style identifiers (`_0x1` Base64-to-Uint8Array, `_0x2` Uint8Array-to-Base64, `_0x3` string decoder, `_0x4` hybrid encryptor, `_0x5` AES-GCM decryptor).
- **Encoded Algorithm Literals:** Web Crypto strings (`spki`, `RSA-OAEP`, `SHA-256`, `AES-GCM`, `raw`, `encrypt`, `decrypt`) are Base64-decoded via `_0x3(...)` at runtime.
- **Strict CSP Compatibility:** No `eval()`, `new Function()`, or inline `<script>` blocks are used; `ui_telemetry.js` is loaded externally with the per-request `nonce`.

---

## 4. Developer Build Step (Node.js 24 Obfuscation)
Keep `ui_telemetry.src.js` in your private repository and compile `ui_telemetry.js` on a developer workstation with **Node.js 24** before deploying to RHEL 9 (no Node.js needed on production servers):

```bash
npx --yes javascript-obfuscator public/ui_telemetry.src.js \
  --output public/ui_telemetry.js \
  --compact true \
  --control-flow-flattening true \
  --control-flow-flattening-threshold 0.75 \
  --dead-code-injection true \
  --dead-code-injection-threshold 0.4 \
  --identifier-names-generator mangled-shuffled \
  --rename-globals false \
  --self-defending true \
  --string-array true \
  --string-array-encoding rc4 \
  --string-array-threshold 0.8 \
  --transform-object-keys true
```

---

## 5. Configuration Flags (`middleware/config.php`)
- `ENABLE_PAYLOAD_CRYPTO`: Set `false` to disable all encryption/decryption immediately (pure pass-through).
- `CRYPTO_REQUIRE_ENCRYPTED`: Set `true` to reject request bodies that are not an encrypted `_p` envelope.
- `CRYPTO_CLIENT_SCRIPT`: File name or web path of the client script. A file name is looked for next to the page and in each parent folder up to the web root.
- `CRYPTO_GET_FORMS_AS_POST`: Set `true` to send GET forms as encrypted POST requests that PHP pages still see as GET.
- `CRYPTO_HANDSHAKE_TOLERANCE`: Seconds the browser has to answer the handshake (default `60`).
- `CRYPTO_SESSION_MAX_AGE`: Seconds a session key stays valid (default `28800`, 8 hours).
- `CRYPTO_REJECT_REPLAY`: Set `true` to accept each encrypted request only once. Reloading a page that came from a POST then gets HTTP 400.
- `CRYPTO_REQUEST_TOLERANCE`: Accepted age of a request when replay rejection is on (default `600`). Allow for slow uploads.
- `SESSION_COOKIE_SECURE`: Set `false` only for plain-HTTP testing.
- `CRYPTO_OBFUSCATE_PUBKEY`: Set `true` to XOR-mask the public key during `?si=1` download.
- `CRYPTO_SENSITIVE_FIELDS`: Array of `<input name="...">` attributes automatically encrypted in outbound HTML forms.
- `CRYPTO_KEY_DIR`: Directory outside web root holding `rsa_priv.pem` and `rsa_pub.pem` (`chmod 640`).
