# PHP 8.0+ (PHP-FPM) Security & Payload Encryption Middleware

![Status](https://img.shields.io/badge/status-v0.4.0--alpha-orange)
![PHP](https://img.shields.io/badge/PHP-8.0%2B-777BB4?logo=php&logoColor=white)
![License](https://img.shields.io/github/license/kishanparekh-techpartner/php-fpm-security-middleware?color=blue)

> **Alpha Release (`v0.4.0-alpha`):** Currently undergoing UAT validation against legacy PHP applications. Validate with `CSP_REPORT_ONLY = true` before enforcing in production.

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
1. **Place the Files (Only `public/` Content Goes in the Web Root):**
   Keep the project outside the web root, for example in `/opt/php-fpm-security-middleware`. Copy only `public/ui_telemetry.js` into the web root of your application. Pages in subfolders find it there; to keep it elsewhere, set `CRYPTO_CLIENT_SCRIPT` (see [Local Settings](#local-settings-configlocalphp)). Never place `keys/`, `middleware/`, `client-src/`, `utils/` or `.git/` where the web server can serve them.

   **Additional safety net on Apache (`.htaccess`):** if the whole project ends up inside the web root by mistake, the shipped `.htaccess` files still keep it closed. `middleware/`, `keys/`, `utils/`, `client-src/` and `reviews/` deny every request, so no key can be downloaded and no file there can be run directly; PHP still loads the middleware through `auto_prepend_file`, which reads the disk. The `.htaccess` in the project folder turns off folder listings and denies dot files and folders (`.git`, `.user.ini`), documentation, shell scripts, SBOM/CBOM files and examples. Only `public/` stays reachable. Know the limits:
   - Apache reads these files only where `AllowOverride` allows it. They need `AllowOverride AuthConfig FileInfo Options=Indexes` (or `All`). With `AllowOverride None`, the Debian and Ubuntu default, Apache ignores them, and the keys can be downloaded. With only some of these permitted, Apache answers HTTP 500 for the whole project folder, so nothing leaks, but the site does not work either.
   - NGINX, LiteSpeed configurations without `.htaccess` support, and the PHP built-in server ignore them. For NGINX, use the snippet below.
   - They are an additional measure only. Keeping the project outside the web root remains the protection to rely on. Check with `curl -i https://your-host/<path>/keys/rsa_priv.pem`, which must return 403 or 404.

   **The same safety net on NGINX:** copy `php-fpm-security-middleware.snippet` to `/etc/nginx/snippets/` and include it in each `server { }` block, above every `location ~` block (NGINX uses the first regex location that matches):
   ```nginx
   include snippets/php-fpm-security-middleware.snippet;
   ```
   Then run `nginx -t && systemctl reload nginx`. The snippet matches this project's own file names, so check it for new files after an upgrade.

   Then generate the RSA key pair in `keys/`. Replace `www-data` with the group PHP-FPM runs as (`apache` or `nginx` on RHEL). The `2` in `2750` makes rotated keys keep that group:
   ```bash
   cd /opt/php-fpm-security-middleware
   sudo chgrp www-data keys && sudo chmod 2750 keys
   sudo ./utils/rotate_rsa_keys.sh
   ```
2. **Build Obfuscated Client JS (Developer Workstation with Node.js 24):**
   Compiles `client-src/telemetry.source.js` into `public/ui_telemetry.js` (Node.js is not required on production servers):
   ```bash
   ./utils/obfuscate-js.sh
   ```
3. **Configure Feature Flags (`middleware/config.local.php`):**
   Set each flag to `true` or `false` in your own `config.local.php`, not in `config.php`. See [Feature Flags](#feature-flags) and [Local Settings](#local-settings-configlocalphp) below.
4. **Hook into PHP-FPM:**
   Add to your PHP-FPM pool config (`/etc/php-fpm.d/www.conf`) and restart `php-fpm`:
   ```ini
   php_admin_value[auto_prepend_file] = /opt/php-fpm-security-middleware/middleware/bootstrap.php
   ; Cookie attributes for sessions the application starts itself
   php_admin_flag[session.cookie_secure] = on
   php_admin_flag[session.cookie_httponly] = on
   php_admin_value[session.cookie_samesite] = Strict
   ```
   This is the preferred method, because no file in the web root names the middleware path. If you can only use `.user.ini`, see `public/.user.ini.RENAME-ME` and block it as shown in the next step.
5. **Block `.user.ini` in the Web Server:**
   PHP-FPM reads `.user.ini` from disk, but the web server would also serve it as a text file and reveal the middleware path. These rules also cover `.user.ini.RENAME-ME`.

   Apache (virtual host or server configuration):
   ```apache
   <FilesMatch "^\.user\.ini">
       Require all denied
   </FilesMatch>
   ```
   NGINX (inside `server { }`, above other regex `location` blocks):
   ```nginx
   location ~ /\.user\.ini {
       return 404;
   }
   ```
   Check that `curl -i https://your-host/.user.ini` returns 403 or 404.
6. **Other Application Cookies (Optional):**
   The middleware sets `Secure`, `HttpOnly` and `SameSite=Strict` on the session cookie only. For cookies the application creates with `setcookie()`, Apache can add a missing `Secure` attribute with `mod_headers`:
   ```apache
   Header always edit Set-Cookie "(?i)^((?:(?!;\s*secure).)+)$" "$1; Secure"
   Header edit Set-Cookie "(?i)^((?:(?!;\s*secure).)+)$" "$1; Secure"
   ```
   NGINX has no equivalent for FastCGI responses; its `proxy_cookie_flags` directive works only with `proxy_pass`. Set the attributes in the application there. Add `HttpOnly` only to cookies that page scripts do not read.
7. **Verify in Browser (`public/legacy_app.php`):**
   Open `https://your-host/legacy_app.php`, choose POST or GET at the top, submit both forms, and click the AJAX buttons while inspecting Network traffic and View Source. The page shows which method PHP saw and whether any field was readable in the address bar. **Submit Arrays** shows that array fields arrive complete and that script tags in values do not run.
8. **Scan Legacy Pages (Optional, Offline):**
   This script lists code that may need a change before the middleware is switched on, with file and line. It only reads files:
   ```bash
   php -d short_open_tag=1 utils/scan_legacy_code.php /var/www/html
   ```
   - `[style]`: inline `style="..."` attributes. `ResponseCspFilter` moves their text into a page-level `<style>` block, so a style built from user data can affect the whole page. `HIGH` means request data such as `$_GET` is inside, `CHECK` means another PHP value is, and `BREAK` means fixed text that the rewrite cannot carry over.
   - `[input]`: `filter_input()` and similar calls on GET or POST data, and `php://input`. These are always `BREAK`, because they see only the encrypted `_p` value.
   - `[output]`: `flush()`, `ob_flush()`, `ob_end_flush()` and similar calls, and a `Content-Length` header set by the page. These are always `BREAK`: an early flush adds the script tag more than once, and a fixed length cuts the rewritten page short. Remove them from HTML pages, or add download and export scripts to `CSP_BYPASS_SCRIPTS`. See STA-10 in [reviews/review-20261216.md](reviews/review-20261216.md#sta-10-medium-early-flushes-and-fixed-lengths-break-pages).

### Feature Flags
All flags are constants with defaults in `middleware/config.php`; change them in `config.local.php`. `MIDDLEWARE_VERSION` in the same file holds the installed version, and `legacy_app.php` shows it.

| Flag | Default | Purpose |
| :--- | :---: | :--- |
| `ENABLE_INPUT_SANITIZER` | `true` | Cleans request values: removes control characters such as NUL, and outer spaces except in `SANITIZER_NO_TRIM_FIELDS`. |
| `ENABLE_OUTPUT_CSP` | `true` | Sends the CSP header and rewrites inline styles and event handlers to match it. |
| `CSP_REPORT_ONLY` | `false` | `true` makes the browser report CSP violations without blocking them. Use it for the first tests. The HTML is still rewritten. |
| `DEBUG_HEADERS` | `false` | `true` adds the `X-App-Mode` and `X-MW-Output` response headers. For testing only. |
| `SESSION_COOKIE_SECURE` | `true` | Sends the session cookie over HTTPS only. Set `false` only for testing over plain HTTP. |
| `SESSION_NAME` | PHP's `session.name`, normally `PHPSESSID` | Name of the session cookie. Set it to the name your application passes to `session_name()`. |
| `ENABLE_PAYLOAD_CRYPTO` | `true` | Encrypts forms, JSON and protected `<input>` values. `false` passes everything through unchanged. |
| `SHOW_JAVASCRIPT_NOTICE` | `true` | With `ENABLE_PAYLOAD_CRYPTO`: shows a red notice at the top of the page when JavaScript is turned off, or when encryption cannot start (no HTTPS, unsupported browser, failed handshake). |
| `CRYPTO_REQUIRE_ENCRYPTED` | `false` | `true` rejects request bodies that are not encrypted (HTTP 400). |
| `CRYPTO_GET_FORMS_AS_POST` | `false` | `true` sends GET forms as encrypted POST requests, while PHP pages still see GET. |
| `CRYPTO_REJECT_REPLAY` | `false` | `true` accepts each encrypted request only once. Reloading the result page of a POST form then gets HTTP 400. |
| `CRYPTO_OBFUSCATE_PUBKEY` | `true` | Hides the look of the public key in the handshake. It adds no protection. |

**`CRYPTO_REQUIRE_ENCRYPTED`:** Test before you enable it. `fetch()` or XHR calls that send `FormData`, `URLSearchParams` objects, XML, or JSON with `PUT`/`PATCH`/`DELETE`, and synchronous XHR calls, are not encrypted by the client and will be rejected. Uploaded file content is never encrypted, and this flag does not check query strings.

**`CRYPTO_GET_FORMS_AS_POST`:** Use cautiously, because both settings have a cost.
- **`false`:** Only GET forms with a protected `<input>` are encrypted, and they are sent in the URL as `?_p=<envelope>`. Encryption makes the URL about 1.8 times longer, so a form with a large payload may be truncated or rejected with HTTP 414. Apache and NGINX accept about 8 KB by default, which leaves roughly 4,000 characters of form data.
- **`true`:** Every same-site GET form is sent as a POST, so the URL length is not a problem and no field appears in the URL or in web server logs. PHP turns the request back into GET before the page runs (`$_GET`, `$_REQUEST`, `REQUEST_METHOD`, `QUERY_STRING`, `REQUEST_URI`), so the legacy code does not change. Reloading or bookmarking results works differently; see section 4.
- POST forms are always sent and received as POST, whatever this flag is set to.

The other settings in the file, such as `CRYPTO_HANDSHAKE_TOLERANCE` and `CRYPTO_SESSION_MAX_AGE`, are limits and sizes. See [README-CRYPTOMW.md](README-CRYPTOMW.md).

### Local Settings (`config.local.php`)
Keep your own values in `middleware/config.local.php`, so that an upgrade can replace `config.php` without losing them. Start from the example:
```bash
cp middleware/config.local.php.example middleware/config.local.php
```
- Use `define()` with the names from `config.php`, and keep only the lines you change. `config.php` loads this file first, and its own values are only defaults. A list, such as `CRYPTO_SENSITIVE_FIELDS`, replaces the default list completely.
- Git ignores `config.local.php`. Back it up with the rest of the server configuration.
- **`SANITIZER_NO_TRIM_FIELDS`:** names of fields whose outer spaces are kept, because the value must arrive exactly as typed, such as a password with a space at the end. The default list holds common names: `password`, `passwd`, `pwd`, `pass`, `passphrase`, `secret`, `current_password`, `old_password`, `new_password`, `confirm_password`, `password_confirmation`, `pin`, `otp` and `security_answer`. Names match at any nesting level (`user[password]`, JSON) and in any letter case. Add the names your application uses. Control characters are still removed.
- **`CRYPTO_CLIENT_SCRIPT`:** a file name, such as the default `ui_telemetry.js`, is looked for next to the page and then in each parent folder up to the web root. Give a path from the web root, such as `/assets/ui_telemetry.js`, if the file is somewhere else or the lookup cannot find it, for example behind URL rewriting.

## 3. SBOM & CBOM Summary (and Generator Script)
Run `./utils/generate_sbom_cbom.sh` to generate CycloneDX `sbom.json` and `cbom.json` manifests.

- **SBOM (Software Bill of Materials):**
  - `php-fpm` (`8.0+` with built-in `ext-openssl`, `ext-json`, `ext-pcre`) — Zero Composer/third-party PHP packages.
  - `openssl-cli` (`1.1.1+ / 3.x`) — Key generation, and RSA-OAEP-SHA256 unwrapping on PHP versions before 8.5.
  - `W3C Web Crypto API` (`window.crypto.subtle`) — Native browser cryptography (zero third-party runtime JS libraries).
- **CBOM (Cryptography Bill of Materials):**
  - **Key Transport:** `RSA-2048` with `OAEP` padding and `SHA-256` digest (`rsa_oaep_md:sha256`).
  - **Payload Encryption:** `AES-256-GCM` (AEAD) with 96-bit random IV (`n0`) and 128-bit authentication tag (`t0`).
  - **CSP & Session Randomness:** 128-bit CSPRNG (`random_bytes(16)` / `crypto.getRandomValues`).

## 4. Disclaimers & Caveats
- **No Prefilled PII Before the Handshake:** The server cannot send prefilled PII until the browser has completed the key handshake. Until then, protected `<input>` values and the same fields in JSON responses are empty. The script completes the handshake on page load and reloads a GET page once to show the values. Complete the handshake on an earlier page, such as the login page, to avoid the reload. Browsers without JavaScript, and API clients that do not perform the handshake, never receive these values.
- **Links From Other Sites and Apps Log Users Out:** The session cookie is `SameSite=Strict`, so the browser does not send it when a user opens a link from WhatsApp, SMS, email or another site, or returns from a payment page. PHP then starts a new session, and the user has to log in again. If your application depends on such links, change `cookie_samesite` to `Lax` in `middleware/CryptoMiddleware.php` and `session.cookie_samesite` in the PHP-FPM pool. `Lax` covers links, but not pages that return with a POST, as some payment gateways do.
- **The Middleware Starts the Session (Assumption):** The session starts before the application runs, with the name in `SESSION_NAME` and `SameSite=Strict`, which VAPT reviews usually require. An application that calls `session_name()` with another name gets a warning and finds no existing logins, so set `SESSION_NAME` to that name in `config.local.php`. Its own `session_name()` call then still logs a harmless warning. Session settings that the application passes to its own `session_start()` call do not apply, because the session is already open. See STA-7 in [reviews/review-20261216.md](reviews/review-20261216.md#sta-7-high-the-middleware-takes-over-the-session).
- **Complements HTTPS:** Payload encryption does **not** replace TLS 1.3 (HTTPS). Always deploy over HTTPS with HSTS enabled.
- **Buffer & Binary Endpoints:** Only `text/html` and `application/json` responses are changed. Other responses, such as CSV, PDF and images, pass through unchanged, but `ob_start()` still holds every response in memory until it ends; add large downloads and image/CAPTCHA endpoints to `CSP_BYPASS_SCRIPTS`.
- **Very Large or Malformed HTML:** If PHP's regular expression limits are reached while a page is rewritten, the visitor gets HTTP 500 with a short "Internal error" message, a reference and the time, instead of a page that bypasses the CSP rewrite or shows protected values as plain text. The PHP error log has the address and the reason under the same reference. Raise `pcre.backtrack_limit` if this happens for a valid page.
- **CSP Does Not Stop HTML Injection:** Every `<script>`, `<style>` and `on*` attribute in the page output gets the nonce, whether the application or an attacker put it there. The CSP header therefore does not protect against reflected or stored XSS in HTML output; the application must still escape what it prints. Approving only known scripts is not a goal for now.
- **Inline Styles:** `style="..."` values are moved into a page-level `<style>` block as they are. A style value that contains `}` can therefore restyle the rest of the page. Keep user data out of `style` attributes; `utils/scan_legacy_code.php` lists them as `[style]`. Escaping `}` is not a goal for now.
- **Inline Event Handlers:** All `on*` attributes, such as `onclick`, `oninput` and `<body onload>`, are moved into one nonce script that runs when the page has loaded. An event that fires before that, such as an image that finishes loading early, does not reach its handler.
- **Endpoint Compromise:** Client-side JS encryption protects data in transit and HTTP logs, but cannot protect against malware or malicious extensions inside an already-compromised browser.
- **Production Hygiene:** Keep `DEBUG_HEADERS = false` (the default) and remove `public/legacy_app.php` before production rollout.

### Browser Support
- **Expected to work:** Chrome, Edge and Samsung Internet based on Chromium 112 or later, Safari 16.4 or later (also on iOS), and Firefox 111 or later. So far tested only in Chromium-based browsers on desktop.
- **Older versions:** Forms may arrive without the name and value of the clicked button.
- **Not supported:** Opera Mini and browsers with JavaScript turned off. Forms are not sent encrypted, or not sent at all. With `SHOW_JAVASCRIPT_NOTICE = true`, a notice tells users that JavaScript is required. Set `CRYPTO_REQUIRE_ENCRYPTED = true` as well to have PHP reject their unencrypted POST forms.
- **HTTPS is required**, also for tests from a phone. Plain HTTP works only on `http://localhost`.

### Cases That May Need Per-Page Changes
The middleware does not cover every possible case. Some applications may need corrections on individual pages, decided case by case. Examples:

| Case | What happens | Suggested correction |
| :--- | :--- | :--- |
| **PII in links that a page builds itself**, such as `<a href="?pan=...&page=2">` (paging, sorting, "view details") | The link is not changed, so the value is readable in browser history and web server logs. | Use a POST form, or put a record ID in the link instead of the PII. |
| **PII in the URL of an AJAX GET call**, such as `$.get('search.php', { pan: ... })` or `fetch('search.php?pan=...')` | The query string is not encrypted, so the value is readable in web server logs. | Send the call as POST with a JSON or URL-encoded body. |
| **Bookmarked or shared search results** from a GET form with a protected `<input>`, such as a search by PAN | The form is sent as `?_p=<envelope>`, and PHP fills `$_GET` again. The URL stops working when the session key ends (HTTP 400). | Let users repeat the search, or use a record ID for links that must last. |
| **Search pages with `CRYPTO_GET_FORMS_AS_POST = true`** | The browser made a POST, so reloading or going back to the results can ask the user to confirm resending the form. The results have no URL to bookmark, and a form on the results page that posts back to "the same URL" no longer carries the search fields. | Keep the flag off if this disturbs users, or add the search fields to that form as hidden inputs. |
| **Pages that read input with `filter_input()`** or `php://input` | PHP gives these the original request, so they see only `_p`. | Read `$_GET` / `$_POST` (with `filter_var()`), or `mw_get_json_body()` for JSON. `utils/scan_legacy_code.php` lists these calls. |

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

## 7. Known Pending Issues & Roadmap (`v0.4.0-alpha`)
- **`eval()` in Legacy JS:** The CSP header blocks `'unsafe-eval'` by default, and the middleware itself uses zero `eval()`, but existing legacy `.js` files calling `eval()`, `new Function()`, or string-based `setTimeout("...")` must still be remediated manually (test with `CSP_REPORT_ONLY = true` first).
- **Large Multipart File Uploads:** Form encryption replaces the non-file fields with `_p` while letting `<input type="file">` submit natively; very large file uploads should still be tested against PHP `post_max_size` and `upload_max_filesize`.
- **Legacy `ob_end_clean()` Conflicts:** Legacy download/export scripts that clear all active output buffers (`while (ob_get_level()) ob_end_clean();`) must be added to `CSP_BYPASS_SCRIPTS` in `middleware/config.php`.
- **Text Output:** Only `<input>` values and JSON responses are protected. Personal data that a page prints as normal text is sent as it is (over HTTPS).
- **One Request at a Time per Session:** PHP keeps the session locked until the page ends, so parallel requests from one user wait for each other. The middleware does not close the session early, because legacy pages that start the session only if `$_SESSION` is not set would then lose what they store, such as a login.
- **Build Tools:** `utils/obfuscate-js.sh` and the CI workflow use the latest stable releases of their tools instead of pinned versions.
