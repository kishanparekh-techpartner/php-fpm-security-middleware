# Changelog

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
