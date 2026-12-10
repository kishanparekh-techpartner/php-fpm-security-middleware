# PHP 8.0+ (PHP-FPM) Security & Payload Encryption Middleware

![Status](https://img.shields.io/badge/status-v0.2.0--alpha-orange)
![PHP](https://img.shields.io/badge/PHP-8.0%2B-777BB4?logo=php&logoColor=white)
![License](https://img.shields.io/github/license/kishanparekh-techpartner/php-fpm-security-middleware?color=blue)

> **Alpha Release (`v0.2.0-alpha`):** Currently undergoing UAT validation against legacy PHP applications. Validate with `CSP_REPORT_ONLY = true` before enforcing in production.

Zero-dependency request/response middleware for legacy PHP 8.0+ applications running under PHP-FPM (`auto_prepend_file` + `ob_start()`).

## 1. What & Why
Legacy PHP applications often span hundreds of files with inline `<script>`, inline `style="..."`, `onclick="..."` handlers, and plaintext form/JSON payloads—making manual remediation slow during VAPT audits.
- **What it does:** Intercepts HTTP requests and responses globally without modifying legacy `.php` source files to enforce strict **CSP nonces**, **baseline input sanitization**, and **hybrid RSA-OAEP (SHA-256) + AES-256-GCM payload encryption**.
- **Why use it:** Enables rapid virtual patching and black-box VAPT clearance (hiding sensitive PII fields in intercepting proxies like Burp Suite and reverse-proxy logs) while teams refactor legacy pages incrementally.

### Documentation Index
- **[ARCHITECTURE.md](ARCHITECTURE.md)** — Execution lifecycle (`auto_prepend_file` + `ob_start`), component responsibilities, and threat model.
- **[README-CRYPTOMW.md](README-CRYPTOMW.md)** — Hybrid RSA-OAEP + AES-GCM wire protocol, stealth naming conventions, and JS build guide.
- **[SECURITY.md](SECURITY.md)** — Vulnerability reporting policy and production hardening checklist.

## 2. How to Setup & Try
1. **Generate / Rotate RSA Key Pair (Outside Web Root):**
   Run the rootless key setup & rotation utility (creates `keys/rsa_priv.pem` and `keys/rsa_pub.pem` with `0640` permissions):
   ```bash
   ./utils/rotate_rsa_keys.sh
   ```
2. **Build Obfuscated Client JS (Developer Workstation with Node.js 24):**
   Compiles `client-src/telemetry.source.js` into `public/ui_telemetry.js` (Node.js is not required on production servers):
   ```bash
   ./utils/obfuscate-js.sh
   ```
3. **Configure Feature Flags (`middleware/config.php`):**
   Toggle `ENABLE_INPUT_SANITIZER`, `ENABLE_OUTPUT_CSP`, `CSP_REPORT_ONLY`, `ENABLE_PAYLOAD_CRYPTO`, and `DEBUG_HEADERS` (`true` or `false`).
4. **Hook into PHP-FPM:**
   Add to your PHP-FPM pool config (`/etc/php-fpm.d/www.conf`) and restart `php-fpm`:
   ```ini
   php_admin_value[auto_prepend_file] = /path/to/php-fpm-security-middleware/middleware/bootstrap.php
   ```
5. **Verify in Browser (`public/legacy_app.php`):**
   Open `https://your-host/legacy_app.php`, submit the form, and click **Test Encrypted fetch()** / **Test Encrypted XHR** while inspecting Network traffic and View Source.

## 3. SBOM & CBOM Summary (and Generator Script)
Run `./utils/generate_sbom_cbom.sh` to generate CycloneDX `sbom.json` and `cbom.json` manifests.

- **SBOM (Software Bill of Materials):**
  - `php-fpm` (`8.0+` with built-in `ext-openssl`, `ext-json`, `ext-pcre`) — Zero Composer/third-party PHP packages.
  - `openssl-cli` (`1.1.1+ / 3.x`) — Key generation and RSA-OAEP-SHA256 unwrapping.
  - `W3C Web Crypto API` (`window.crypto.subtle`) — Native browser cryptography (zero third-party runtime JS libraries).
- **CBOM (Cryptography Bill of Materials):**
  - **Key Transport:** `RSA-2048` with `OAEP` padding and `SHA-256` digest (`rsa_oaep_md:sha256`).
  - **Payload Encryption:** `AES-256-GCM` (AEAD) with 96-bit random IV (`n0`) and 128-bit authentication tag (`t0`).
  - **CSP & Session Randomness:** 128-bit CSPRNG (`random_bytes(16)` / `crypto.getRandomValues`).

## 4. Disclaimers & Caveats
- **Complements HTTPS:** Payload encryption does **not** replace TLS 1.3 (HTTPS). Always deploy over HTTPS with HSTS enabled.
- **Buffer & Binary Endpoints:** `ob_start()` buffers `text/html` in memory; exclude binary downloads, PDFs, and image/CAPTCHA endpoints via `CSP_BYPASS_SCRIPTS` or non-HTML `Content-Type` headers.
- **Endpoint Compromise:** Client-side JS encryption protects data in transit and HTTP logs, but cannot protect against malware or malicious extensions inside an already-compromised browser.
- **Production Hygiene:** Set `DEBUG_HEADERS = false` and remove `public/legacy_app.php` before production rollout.

## 5. References
- [MDN Content Security Policy (CSP) Guide](https://mozilla.org) — Official documentation on CSP directives, dynamic nonces, and eliminating `'unsafe-inline'`.
- [W3C Web Cryptography API Specification](https://w3.org) — Browser standard for `SubtleCrypto` (`RSA-OAEP` and `AES-GCM`).
- [PHP Output Control (`ob_start`) Manual](https://php.net) — Official PHP documentation for response output buffering and transformation callbacks.
- [OWASP CycloneDX Authoritative Guide to CBOM](https://cyclonedx.org) — Standard schema for documenting cryptographic algorithms, key sizes, and protocols.

## 6. Regulatory & Compliance Alignment
This middleware is designed to assist engineering teams in meeting technical security controls during VAPT audits and regulatory reviews, including:
- **India DPDP Act, 2023 & IT Act (SPDI Rules):** Supports technical safeguards (encryption and data minimization) to protect personal data against unauthorized disclosure.
- **RBI / CERT-In VAPT Security Guidelines:** Prevents plaintext PII visibility in intercepting proxies (e.g., Burp Suite) and intermediate reverse-proxy/WAF logs.
- **OWASP ASVS:** Implements authenticated encryption (`AES-256-GCM`), `RSA-OAEP (SHA-256)` key wrapping, and strict nonce-based CSP headers.

## 7. Known Pending Issues & Roadmap (`v0.2.0-alpha`)
- **`eval()` in Legacy JS:** The CSP header blocks `'unsafe-eval'` by default, and the middleware itself uses zero `eval()`, but existing legacy `.js` files calling `eval()`, `new Function()`, or string-based `setTimeout("...")` must still be remediated manually (test with `CSP_REPORT_ONLY = true` first).
- **Large Multipart File Uploads:** Form encryption disables non-file inputs and attaches `_p` while letting `<input type="file">` submit natively; very large file uploads should still be tested against PHP `post_max_size` and `upload_max_filesize`.
- **Legacy `ob_end_clean()` Conflicts:** Legacy download/export scripts that clear all active output buffers (`while (ob_get_level()) ob_end_clean();`) must be added to `CSP_BYPASS_SCRIPTS` in `middleware/config.php`.
- **Multi-Tab Session Rotation:** Outbound S2C encryption uses a single per-session key (`$_SESSION['ui_s0']`); multi-tab concurrency edge cases are scheduled for `v0.2.0-beta`.
