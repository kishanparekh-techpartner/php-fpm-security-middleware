<?php
declare(strict_types=1);

final class RequestSanitizer
{
    public static function handle(): void
    {
        if (!ENABLE_INPUT_SANITIZER || PHP_SAPI === 'cli') {
            return;
        }

        $_GET     = self::clean($_GET);
        $_POST    = self::clean($_POST);
        $_COOKIE  = self::clean($_COOKIE);
        $_REQUEST = self::clean($_REQUEST);

        // Sanitize JSON body already decrypted by CryptoMiddleware (or raw JSON if crypto is off)
        if (isset($GLOBALS['MW_JSON_BODY']) && is_array($GLOBALS['MW_JSON_BODY'])) {
            $GLOBALS['MW_JSON_BODY'] = self::clean($GLOBALS['MW_JSON_BODY']);
        } else {
            $ct = (string)($_SERVER['CONTENT_TYPE'] ?? '');
            if (stripos($ct, 'application/json') !== false) {
                $raw = (string)file_get_contents('php://input');
                $dec = json_decode($raw, true);
                if (is_array($dec)) {
                    $GLOBALS['MW_JSON_BODY'] = self::clean($dec);
                }
            }
        }
    }

    private static function clean(mixed $v): mixed
    {
        if (is_array($v)) {
            $out = [];
            foreach ($v as $k => $val) {
                $cleanKey = is_string($k) ? (string)preg_replace('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/', '', $k) : $k;
                $out[$cleanKey] = self::clean($val);
            }
            return $out;
        }
        if (is_string($v)) {
            $v = str_replace("\0", '', $v);
            $v = (string)preg_replace('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/', '', $v);
            return trim($v);
        }
        return $v;
    }
}

function mw_get_json_body(): array
{
    return isset($GLOBALS['MW_JSON_BODY']) && is_array($GLOBALS['MW_JSON_BODY'])
        ? $GLOBALS['MW_JSON_BODY']
        : [];
}
