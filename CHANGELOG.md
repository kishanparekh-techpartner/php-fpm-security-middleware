# Changelog

## [0.4.0-alpha] - 2026-12-25
### Fixed
- CSV, images, plain text and other non-HTML responses are no longer changed. Page fragments without `</body>` no longer get the script tag; the script in the page fills their protected fields (STA-3).
- A submit that the page cancels, for example after failed validation, is no longer sent. Pages that stop the event from reaching other handlers still get their form sent encrypted (STA-4).
- The client script is found from pages in subfolders (STA-8).
- When a regular expression hits PHP's limit, the page is no longer blank: the visitor gets HTTP 500 with a short message and a reference, and the reason is logged under that reference (STA-12).
- Every `on*` attribute is converted, not only five, and an element with several handlers keeps all of them. `data-onclick` and text inside other attributes are no longer taken for handlers. `<body onload>` and similar handlers run on the window (STA-11).
- `$` and `\` in inline `style` attributes are no longer changed or lost when the styles are moved into the page's `<style>` block (STA-6).
- PHP 8.0 compatibility: four internal functions used the PHP 8.1 `never` return type.
- Passwords and other fields in `SANITIZER_NO_TRIM_FIELDS` keep their outer spaces (STA-14).
- `formaction`, `formmethod`, `formenctype` and `formtarget` on the clicked button are honoured (STA-16). Older browsers no longer drop the clicked button's name and value.
### Added
- `middleware/config.local.php` for local settings that override `config.php` and survive upgrades, with `config.local.php.example`.
- `SANITIZER_NO_TRIM_FIELDS` setting.
- `utils/scan_legacy_code.php` flags early flushes and `Content-Length` headers set by pages (`[output]`, STA-10).
- `SESSION_NAME` setting for applications that use their own session cookie name (STA-7).
- `.htaccess` files for Apache as an additional measure if the project is placed inside the web root by mistake: `middleware/`, `keys/`, `utils/`, `client-src/` and `reviews/` deny all requests, and the project folder blocks listings, dot files and folders, documentation and scripts (SEC-4).
- `php-fpm-security-middleware.snippet`, the same protection for NGINX.
- CI checks every PHP file (PHP 8.0 checked only the first) and runs with read-only repository permissions.
### Documented
- The CSP header does not stop HTML injection, inline styles are moved as they are, and sessions stay locked for the whole request (README section 4 and 7).

## [0.3.0-alpha] - 2026-12-16
### Security
- The response key is no longer readable in `?si=1`. The browser now creates one session key, sends it wrapped with RSA and a one-time challenge, and both directions use it.
- Before the handshake, protected inputs and JSON fields are sent empty, and no same-origin POST form is sent, including `form.submit()` calls.
### Fixed
- Protected inputs written without quotes (`name=email value=...`), or with a `data-name` or `data-value` attribute in front, are no longer sent readable.
- Protected fields are filled again after page load (broken since v0.2.0-alpha), also for names such as `phone[]`.
- GET forms work again. Those with a protected field, such as a search by PAN, are sent encrypted and decrypted into `$_GET`; others are sent as they are. Requests to other sites are no longer encrypted.
- XHR handlers always see the decrypted response, also with `responseType = 'json'`. Loading the script twice no longer encrypts twice.
- Inline event handlers holding escaped `</script>` text no longer become live scripts (`ResponseCspFilter.php`). Handler code with `$` is no longer altered.
- Encrypted forms and jQuery URL-encoded requests keep repeated fields (`items[]`), multi-selects and the clicked button.
### Added
- `CRYPTO_GET_FORMS_AS_POST` flag to send GET forms as encrypted POST requests that PHP pages still see as GET (default `false`).
- `CRYPTO_REQUIRE_ENCRYPTED` flag to reject plaintext request bodies (default `false`).
- `CRYPTO_HANDSHAKE_TOLERANCE`, `CRYPTO_SESSION_MAX_AGE`, `CRYPTO_REJECT_REPLAY` and `CRYPTO_REQUEST_TOLERANCE` settings. Rejected requests are logged with the reason.
- GET/POST choice, array fields, script tag checks and a `favicon.ico` in `public/legacy_app.php`.
- `SESSION_COOKIE_SECURE` flag; the session cookie now has `Secure` by default.
- `utils/scan_legacy_code.php`, an offline scan of legacy pages for inline styles that contain PHP values, and for `filter_input()` and `php://input`.
- `MIDDLEWARE_VERSION` constant, shown in `public/legacy_app.php`, and a feature flag table in the README.
- `MiddlewareUtils::browserInfo()` and `MiddlewareUtils::browserLabel()`; `public/legacy_app.php` shows the browser, its version and the device type.
- `SHOW_JAVASCRIPT_NOTICE` flag (default `true`): a notice on the page when JavaScript is turned off or encryption cannot start.
- Browser support list and a `SameSite=Strict` caveat in the README.
- Install steps for file placement, `.user.ini` blocking and cookie attributes.
### Changed
- `fetch()` responses that are not JSON reach the page without waiting for the whole body.
- PHP 8.5 and later decrypt the handshake without starting the `openssl` program. A handshake needs an open challenge, and a failed one uses up all open challenges of that session.
- Malformed `_p` envelopes always get the same HTTP 400 response.
- `DEBUG_HEADERS` defaults to `false`.
- The encrypted request format changed: deploy `ui_telemetry.js` and the PHP files together, and clear cached copies of the script.

## [0.2.0-alpha] - 2026-12-10
### Added
- Synchronous `<form>` submit interception in `telemetry.source.js` (prevents plaintext fallback on rapid submissions).
- Full `XMLHttpRequest` JSON & URL-encoded form encryption/decryption for jQuery 3.6 (`$.ajax` / `$.post`).
- CSSOM `[style*="display: ..."]` overrides in `ResponseCspFilter.php` for jQuery `.show()` / `.toggle()` compatibility under strict CSP.
- Updated `public/legacy_app.php` with jQuery 3.6.4 integration tests.

## - 2026-12-08
### Added
- Inbound request sanitization middleware (`RequestSanitizer.php`) with single-pass JSON caching (`mw_get_json_body()`).
- Outbound CSP nonce generator and inline `style`/`onclick` attribute rewriter (`ResponseCspFilter.php`).
- Hybrid RSA-OAEP (SHA-256) + AES-256-GCM bidirectional payload encryption (`CryptoMiddleware.php` + `ui_telemetry.src.js`).
- Atomic RSA key rotation script (`./utils/rotate_rsa_keys.sh`) and CycloneDX SBOM/CBOM generator (`./utils/generate_sbom_cbom.sh`).
