<?php
declare(strict_types=1);
final class RequestSanitizer {
    public static function handle(): void {
        if (!ENABLE_INPUT_SANITIZER || PHP_SAPI === 'cli') {
            if (DEBUG_HEADERS && !headers_sent()) header('X-MW-Input: passthrough');
            return;
        }
        if (DEBUG_HEADERS && !headers_sent()) header('X-MW-Input: active');
        $_GET = self::clean($_GET); $_POST = self::clean($_POST);
        $_COOKIE = self::clean($_COOKIE); $_REQUEST = self::clean($_REQUEST);

        // 2. Single-pass JSON body sanitization (handles both encrypted & plain JSON)
        $contentType = (string)($_SERVER['CONTENT_TYPE'] ?? '');
        if (stripos($contentType, 'application/json') !== false) {
            if (isset($GLOBALS['MW_JSON_BODY']) && is_array($GLOBALS['MW_JSON_BODY'])) {
                // Already decrypted by CryptoMiddleware; sanitize decrypted values in place
                $GLOBALS['MW_JSON_BODY'] = self::sanitizeRecursive($GLOBALS['MW_JSON_BODY']);
            } else {
                $raw = (string)file_get_contents('php://input');
                if ($raw !== '') {
                    $decoded = json_decode($raw, true);
                    if (json_last_error() !== JSON_ERROR_NONE || !is_array($decoded)) {
                        http_response_code(400);
                        header('Content-Type: application/json; charset=UTF-8');
                        exit(json_encode(['error' => 'Malformed JSON rejected by input middleware']));
                    }
                    $GLOBALS['MW_JSON_BODY'] = self::sanitizeRecursive($decoded);
                }
            }
        }
    }
    private static function clean(mixed $v): mixed {
        if (is_array($v)) {
            $out = [];
            foreach ($v as $k => $val) $out[is_string($k) ? self::str($k) : $k] = self::clean($val);
            return $out;
        }
        return is_string($v) ? self::str($v) : $v;
    }
    private static function str(string $s): string {
        return trim((string)preg_replace('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/', '', $s));
    }
}
function mw_get_json_body(): array {
    return is_array($GLOBALS['MW_JSON_BODY'] ?? null)
        ? $GLOBALS['MW_JSON_BODY']
        : (json_decode((string)file_get_contents('php://input'), true) ?: []);
}
