# CryptoMiddleware — Transparent Payload Encryption & Obfuscation Guide

## 1. Purpose & Architecture Overview
`CryptoMiddleware` is a zero-dependency PHP 8.0+ (`auto_prepend_file` + `ob_start`) and Web Crypto (`ui_telemetry.js`) layer designed to satisfy VAPT black-box (Burp Suite) and source-audit requirements without altering legacy `.php` application logic.

- **Inbound (`Request`):** Intercepts encrypted `application/x-www-form-urlencoded`, `multipart/form-data`, and `application/json` requests, unwraps the ephemeral AES-256 key via **RSA-OAEP (SHA-256)**, decrypts via **AES-256-GCM**, and populates `$_POST`, `$_REQUEST`, and `$GLOBALS['MW_JSON_BODY']` before legacy page code executes.
- **Outbound (`Response`):** Encrypts sensitive `<input value="...">` fields in HTML responses (`data-ui-v`) and encrypts JSON response payloads (`{"_p": ...}`) using a per-session **AES-256-GCM** key (`ui_s0`), then injects `ui_telemetry.js` with a dynamic CSP `nonce`.

---

## 2. End-to-End Operational Flow
1. **Bootstrap (`GET <page>?si=1`):**
   - `ui_telemetry.js` requests `?si=1` from the current endpoint.
   - PHP loads `rsa_pub.pem` (SPKI DER), optionally XOR-masks it (`f0=1`) with a 32-byte random mask (`m0`), and returns `{ f0, m0, r0, s0 }`.
   - Browser unmasks `r0` in memory and imports `kRsa` (`RSA-OAEP`, `SHA-256`) and `kSym` (`AES-GCM`).
2. **Initial Page Load Decryption (`DOMContentLoaded`):**
   - PHP replaces sensitive `<input name="..." value="secret">` attributes with `value="" data-ui-v="<b64_envelope>"`.
   - `ui_telemetry.js` decrypts `data-ui-v` using `kSym`, sets `el.value`, and removes `data-ui-v` from the DOM.
3. **Outbound Submission (`Form` / `fetch`):**
   - Browser generates a fresh 256-bit `AES-GCM` key and 12-byte random IV (`n0`), encrypts the payload (`d0` + 16-byte tag `t0`), and wraps the AES key (`k0`) with `kRsa`.
   - Form inputs (excluding `type="file"`) are disabled and replaced by a single hidden field `_p=<base64_json>`. JSON `fetch()` bodies become `{"_p":"<base64_json>"}`.
4. **Backend Unpacking (`CryptoMiddleware::handleInbound`):**
   - PHP unwraps `k0` using `rsa_priv.pem` (`RSA-OAEP` + `SHA-256`), decrypts `d0` with `AES-256-GCM`, and injects clean key-value pairs back into `$_POST`, `$_REQUEST`, and `mw_get_json_body()`.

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
| Wrapped 256-bit AES Key | `k0` | Inside `_p` Base64 JSON envelope |
| 12-byte Random IV / Nonce | `n0` | Inside `_p` and `data-ui-v` envelopes |
| 16-byte GCM Authentication Tag | `t0` | Inside `_p` and `data-ui-v` envelopes |
| AES-256-GCM Ciphertext | `d0` | Inside `_p` and `data-ui-v` envelopes |
| Public Key Masking Flag & Mask | `f0`, `m0` | `?si=1` JSON response (`1` = XOR-masked) |
| Masked SPKI Public Key & S2C Key | `r0`, `s0` | `?si=1` JSON response |

### B. PHP Conventions (`CryptoMiddleware.php`)
- **Session Key Naming:** Stored under `$_SESSION['ui_s0']` rather than descriptive names.
- **No Plaintext PEM on Wire:** `serveBootstrapInfo()` strips `-----BEGIN/END PUBLIC KEY-----` headers and XOR-masks the binary DER bytes when `CRYPTO_OBFUSCATE_PUBKEY` is `true`.
- **SAST-Clean RSA-OAEP-SHA256:** Uses `openssl pkeyutl -pkeyopt rsa_padding_mode:oaep -pkeyopt rsa_oaep_md:sha256` with `escapeshellarg()` so zero legacy `SHA-1` identifiers appear in PHP source code.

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
- `CRYPTO_OBFUSCATE_PUBKEY`: Set `true` to XOR-mask the public key during `?si=1` download.
- `CRYPTO_SENSITIVE_FIELDS`: Array of `<input name="...">` attributes automatically encrypted in outbound HTML forms.
- `CRYPTO_KEY_DIR`: Directory outside web root holding `rsa_priv.pem` and `rsa_pub.pem` (`chmod 640`).
