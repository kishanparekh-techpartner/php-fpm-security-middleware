<?php
declare(strict_types=1);

// =========================================================================
// TOP-LEVEL FEATURE FLAGS & CONFIGURABLE CRYPTO PARAMETERS (ZERO HARDCODING)
// =========================================================================
define('MIDDLEWARE_VERSION', 'v0.3.0-alpha');

define('ENABLE_INPUT_SANITIZER', true);
define('ENABLE_OUTPUT_CSP',      true);
define('CSP_REPORT_ONLY',        false);
define('DEBUG_HEADERS',          false); // true = add X-App-Mode / X-MW-Output headers (testing only)
define('SESSION_COOKIE_SECURE',  true);  // false only for plain-HTTP testing; browsers then send the cookie unencrypted

define('ENABLE_PAYLOAD_CRYPTO',   true);  // false = pure pass-through
define('SHOW_JAVASCRIPT_NOTICE',  true);  // true = with ENABLE_PAYLOAD_CRYPTO: show a notice on the page when JavaScript is off or encryption cannot start
define('CRYPTO_REQUIRE_ENCRYPTED', false); // true = reject request bodies that are not an encrypted _p envelope
// CRYPTO_GET_FORMS_AS_POST - use cautiously, both settings have a cost:
//   false = GET forms with a protected field are sent in the URL as ?_p=<envelope>. Encryption makes the URL about
//           1.8 times longer, so a large form may be truncated or rejected (HTTP 414; Apache and NGINX allow about 8 KB).
//   true  = the browser sends every GET form as POST, so there is no URL length problem; PHP pages still see a normal
//           GET request. Reloading results may ask to resend the form, and results have no URL to bookmark.
define('CRYPTO_GET_FORMS_AS_POST', false);
define('CRYPTO_OBFUSCATE_PUBKEY', true);  // true = strip PEM markers & XOR-mask public key with a random mask
define('CRYPTO_HANDSHAKE_TOLERANCE', 60); // Seconds the browser has to answer a handshake challenge
define('CRYPTO_SESSION_MAX_AGE', 28800);  // Seconds a session key stays valid before a new handshake is needed (8 hours)
define('CRYPTO_REJECT_REPLAY',    false); // true = accept each encrypted request once (reloading a POST result page then gets HTTP 400)
define('CRYPTO_REQUEST_TOLERANCE', 600);  // With CRYPTO_REJECT_REPLAY: accepted age of a request in seconds, upload time included
define('CRYPTO_RSA_BITS',         2048);  // RSA modulus length (2048 / 3072 / 4096)
define('CRYPTO_AES_KEY_BYTES',    32);    // 32 bytes = AES-256-GCM (16 = AES-128-GCM)
define('CRYPTO_IV_BYTES',         12);    // 12 bytes = standard GCM IV length
define('CRYPTO_TAG_BYTES',        16);    // 16 bytes = 128-bit GCM authentication tag
define('CRYPTO_HASH_ALGO',        'sha256');
define('CRYPTO_BOOT_PARAM',       'si');  // Neutral query parameter (?si=1)
define('CRYPTO_CLIENT_SCRIPT',    'ui_telemetry.js');

define('CRYPTO_KEY_DIR',          dirname(__DIR__) . '/keys');
define('CRYPTO_SENSITIVE_FIELDS', ['username', 'email', 'id_number', 'pan', 'ssn', 'phone']);
define('CSP_BYPASS_SCRIPTS',      ['securimage_show.php', 'download.php']);
