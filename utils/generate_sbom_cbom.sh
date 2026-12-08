#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TS=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
PHP_VER=$(php -r 'echo PHP_VERSION;' 2>/dev/null || echo "8.0+")
OSSL_VER=$(openssl version 2>/dev/null || echo "OpenSSL 3.x")

cat <<JSON > "${ROOT_DIR}/sbom.json"
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "version": 1,
  "metadata": { "timestamp": "${TS}", "component": { "name": "php-fpm-security-middleware", "type": "application" } },
  "components": [
    { "name": "php-fpm", "version": "${PHP_VER}", "type": "platform", "description": "Core PHP runtime with ext-openssl, ext-json, ext-pcre" },
    { "name": "openssl-cli", "version": "${OSSL_VER}", "type": "library", "description": "System OpenSSL binary used for RSA-OAEP-SHA256 key unwrapping & key generation" },
    { "name": "web-crypto-api", "version": "W3C-Level-1", "type": "library", "description": "Native browser window.crypto.subtle API (zero external JS dependencies)" }
  ]
}
JSON

cat <<JSON > "${ROOT_DIR}/cbom.json"
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "version": 1,
  "metadata": { "timestamp": "${TS}", "component": { "name": "php-fpm-security-middleware-cbom", "type": "application" } },
  "cryptoAssets": [
    { "name": "RSA-OAEP-2048", "algorithm": "RSA", "keySize": 2048, "padding": "OAEP", "hash": "SHA-256", "usage": "Asymmetric transport wrapping of ephemeral AES keys" },
    { "name": "AES-256-GCM", "algorithm": "AES", "keySize": 256, "mode": "GCM", "ivBits": 96, "tagBits": 128, "usage": "Authenticated encryption of C2S and S2C payloads" },
    { "name": "CSPRNG-Nonce", "algorithm": "random_bytes / crypto.getRandomValues", "keySize": 128, "usage": "Per-request CSP script/style nonces and GCM IVs" },
    { "name": "SHA-384-SRI", "algorithm": "SHA-384", "usage": "Optional Subresource Integrity verification for static JS/CSS assets" }
  ]
}
JSON

echo "OK: Generated ${ROOT_DIR}/sbom.json and ${ROOT_DIR}/cbom.json"
