# Security Policy & Hardening Checklist

## Reporting a Vulnerability
If you discover a security issue in this middleware, please report it privately via GitHub Security Advisories or contact the maintainers directly rather than opening a public issue.

## Production Deployment Checklist
1. **Enforce HTTPS (TLS 1.3) + HSTS:** Application-layer payload encryption supplements—and never replaces—HTTPS. Always serve pages over `https://` (`window.crypto.subtle` is disabled by browsers on plain HTTP).
2. **Disable Debug Headers & Logs:** Keep `DEBUG_HEADERS = false` (the default) in `middleware/config.php` before deploying to production.
3. **Protect Private Keys (`0640`):** Store `rsa_priv.pem` outside the public document root with `0640` permissions (owned by the deployment user, read-only group access for PHP-FPM).
4. **Rotate Keys Periodically:** Schedule `rotate_rsa_keys.sh` via cron so RSA key pairs rotate automatically while retaining `rsa_priv.prev.pem` for in-flight forms.
5. **Hide the Middleware Path:** Keep everything except `public/` content outside the web root, and block `.user.ini` in Apache or NGINX (see README section 2).
6. **Reject Plain Text:** After testing, set `CRYPTO_REQUIRE_ENCRYPTED = true` so request bodies without a valid envelope get HTTP 400.
7. **Context-Aware Output Encoding:** Because `ResponseCspFilter` stamps a valid `nonce` onto all `<script>` tags, ensure any user-supplied variables printed inside `<script>` blocks use `json_encode()`.
