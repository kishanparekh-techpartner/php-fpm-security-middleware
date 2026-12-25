# System Architecture & Security Design

## 1. Architectural Goal
This middleware provides a zero-dependency **virtual-patching and transport-hardening wrapper** for legacy PHP 8.0+ applications running under PHP-FPM. It enforces strict Content Security Policy (CSP) nonces, baseline inbound request sanitization, and bidirectional application-layer payload encryption (Hybrid RSA-OAEP + AES-256-GCM) without requiring modifications to legacy page business logic.

---

## 2. Execution Pipeline (`auto_prepend_file` + `ob_start`)

Every HTTP request passes through a four-stage lifecycle before and after the legacy PHP script executes:

```text
Incoming HTTP Request (HTTPS)
        │
        ▼
┌───────────────────────────────────────────────────────────┐
│ 1. bootstrap.php (Invoked via PHP-FPM auto_prepend_file)  │
└───────────────────────────────────────────────────────────┘
        │
        ├──► [2. CryptoMiddleware::handleInbound()]
        │      • ?si=1 handshake: receives the browser's session key (RSA-OAEP)
        │      • Decrypts AES-256-GCM (_p) with the session key
        │      • Hydrates \$_POST, \(_REQUEST, and\)GLOBALS['MW_JSON_BODY']
        │
        ├──► [3. RequestSanitizer::handle()]
        │      • Strips null bytes & ASCII control characters recursively
        │      • Sanitizes JSON body once (avoids double JSON decode tax)
        │
        ├──► [4. ResponseCspFilter::register()]
        │      • Generates 128-bit cryptographic nonce & sets CSP header
        │      • Registers ob_start() output buffer callback
        │
        ▼
┌───────────────────────────────────────────────────────────┐
│ 5. Legacy PHP Application Page (Unmodified Source Code)   │
│    Reads \(_GET / \)_POST / mw_get_json_body(), renders HTML│
└───────────────────────────────────────────────────────────┘
        │
        ▼
┌───────────────────────────────────────────────────────────┐
│ 6. Output Buffer Callback (On Script Completion)          │
│    • ResponseCspFilter: Extracts inline style="" & on*()  │
│      into nonced <style>/<script> blocks; stamps nonces   │
│    • CryptoMiddleware: Encrypts sensitive <input> values  │
│      (data-ui-v) & JSON responses (_p); injects client JS │
└───────────────────────────────────────────────────────────┘
        │
        ▼
Outgoing HTTP Response (Headers + CSP Nonced / Encrypted Body)
```

---

## 3. Component Responsibilities

| Component | File | Responsibility |
| :--- | :--- | :--- |
| **Configuration** | `middleware/config.php` | Centralizes feature toggles (`ENABLE_INPUT_SANITIZER`, `ENABLE_OUTPUT_CSP`, `ENABLE_PAYLOAD_CRYPTO`), key lengths, sensitive field names, and bypass lists. |
| **Inbound/Outbound Crypto** | `middleware/CryptoMiddleware.php` | Manages public key bootstrap (`?si=1`), RSA-OAEP (SHA-256) key unwrapping, AES-256-GCM decryption/encryption, and sensitive `<input>` attribute masking. |
| **Inbound Sanitizer** | `middleware/RequestSanitizer.php` | Performs single-pass recursive control-character stripping across superglobals and caches decoded JSON in `$GLOBALS['MW_JSON_BODY']`. |
| **Helpers** | `middleware/MiddlewareUtils.php` | Derives browser name, version, system and device type from the `User-Agent` header, for display only. Detects the response type, and turns PCRE limit failures into exceptions. |
| **Settings** | `middleware/config.php`, `middleware/config.local.php` | Defaults, and the local values that override them. |
| **Outbound CSP Rewriter** | `middleware/ResponseCspFilter.php` | Emits strict `Content-Security-Policy` headers with per-request nonces and refactors legacy inline styles/event handlers into nonced blocks. |
| **Client Web Crypto Agent** | `public/ui_telemetry.src.js` | Browser-side `window.crypto.subtle` agent that unmasks the server public key, decrypts `data-ui-v` form fields on load, and transparently encrypts `<form>`, `fetch()`, and `XMLHttpRequest` payloads. |

---

## 4. Cryptographic Design & Standards Alignment

* **Asymmetric Key Transport:** RSA-2048 (configurable via `CRYPTO_RSA_BITS`) with **OAEP padding and SHA-256** (`rsa_oaep_md:sha256`).
* **Symmetric Authenticated Encryption:** **AES-256-GCM** (`CRYPTO_AES_KEY_BYTES = 32`) with a fresh 96-bit random IV (`CRYPTO_IV_BYTES = 12`) and 128-bit authentication tag (`CRYPTO_TAG_BYTES = 16`) per message.
* **One Session Key, Made by the Browser:** The browser creates the AES key and sends it once, wrapped with RSA together with the server's one-time random value and time. The same key is used in both directions. Until then, protected values are sent empty.
* **Key Rotation & Grace Window:** `rotate_rsa_keys.sh` generates keys atomically (`mktemp` + `mv`) with `0640` permissions and retains the previous private key (`rsa_priv.prev.pem`) so in-flight sessions do not fail during rotation.
* **CSP Enforcement:** Eliminates `'unsafe-inline'` and `'unsafe-eval'` by binding dynamic per-request nonces (`random_bytes(16)`) to `<script>` and `<style>` blocks.

---

## 5. Threat Model & Operational Boundaries

1. **Complements TLS (Does Not Replace HTTPS):** Application-layer encryption prevents plaintext PII exposure in intermediate reverse-proxy logs, browser network inspectors, and intercepting HTTP proxies, while HTTPS (TLS 1.3) + HSTS provides server authentication against active network Man-in-the-Middle (MiTM) attacks.
2. **Endpoint Trust Boundary:** Client-side JavaScript cryptography protects data in transit and in HTTP logs, but cannot defend against malware or rogue extensions executing inside an already-compromised client browser.
3. **Buffer Memory & Streaming Endpoints:** Because `ob_start()` buffers `text/html` output in memory before rewriting, binary downloads, image generators (e.g., CAPTCHA endpoints), and large file exports must be listed in `CSP_BYPASS_SCRIPTS` or emit non-HTML `Content-Type` headers.
