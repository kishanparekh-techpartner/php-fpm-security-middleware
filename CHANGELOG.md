# Changelog

## - 2026-12-08
### Added
- Inbound request sanitization middleware (`RequestSanitizer.php`) with single-pass JSON caching (`mw_get_json_body()`).
- Outbound CSP nonce generator and inline `style`/`onclick` attribute rewriter (`ResponseCspFilter.php`).
- Hybrid RSA-OAEP (SHA-256) + AES-256-GCM bidirectional payload encryption (`CryptoMiddleware.php` + `ui_telemetry.src.js`).
- Atomic RSA key rotation script (`./utils/rotate_rsa_keys.sh`) and CycloneDX SBOM/CBOM generator (`./utils/generate_sbom_cbom.sh`).
