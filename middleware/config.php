<?php
declare(strict_types=1);

// =========================================================================
// TOP-LEVEL FEATURE FLAGS & CONFIGURABLE CRYPTO PARAMETERS (ZERO HARDCODING)
// =========================================================================
define('ENABLE_INPUT_SANITIZER', true);
define('ENABLE_OUTPUT_CSP',      true);
define('CSP_REPORT_ONLY',        false);
define('DEBUG_HEADERS',          true);

define('ENABLE_PAYLOAD_CRYPTO',   true);  // false = pure pass-through
define('CRYPTO_OBFUSCATE_PUBKEY', true);  // true = strip PEM markers & XOR-mask public key with session key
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
