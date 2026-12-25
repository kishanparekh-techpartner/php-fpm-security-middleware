<?php
declare(strict_types=1);

final class ResponseCspFilter
{
    /** One HTML attribute: its name, then an optional double-quoted, single-quoted or unquoted value. */
    private const ATTRIBUTE = '([^\\s"\'<>\\/=]++)(?:\\s*+=\\s*+("[^"]*+"|\'[^\']*+\'|[^\\s>]++))?+'; // As in browsers, an unquoted value ends at a space or >
    // Outer tag pattern: ATTRIBUTE adds its own groups, so the end of the tag is a named group
    /** Handlers on <body> or <frameset> that the browser runs for the window. */
    private const WINDOW_EVENTS = ['load', 'unload', 'beforeunload', 'resize', 'scroll', 'hashchange', 'popstate', 'pageshow',
                                   'pagehide', 'online', 'offline', 'message', 'storage', 'error', 'focus', 'blur', 'afterprint', 'beforeprint'];

    public static function register(): void
    {
        $scriptName = basename((string)($_SERVER['SCRIPT_NAME'] ?? ''));
        $bypassed   = in_array($scriptName, CSP_BYPASS_SCRIPTS, true);

        if ((!ENABLE_OUTPUT_CSP && !ENABLE_PAYLOAD_CRYPTO) || PHP_SAPI === 'cli' || $bypassed) {
            if (DEBUG_HEADERS && !headers_sent()) {
                header('X-MW-Output: passthrough');
            }
            return;
        }

        $nonce = base64_encode(random_bytes(16));
        $GLOBALS['CSP_NONCE'] = $nonce;

        if (ENABLE_OUTPUT_CSP) {
            $hdr    = CSP_REPORT_ONLY ? 'Content-Security-Policy-Report-Only' : 'Content-Security-Policy';
            $policy = "default-src 'self'; script-src 'self' 'nonce-{$nonce}'; style-src 'self' 'nonce-{$nonce}'; img-src 'self' data:; object-src 'none'; base-uri 'self';";
            header("{$hdr}: {$policy}");
            if (DEBUG_HEADERS) {
                header('X-MW-Output: active');
            }
        } elseif (DEBUG_HEADERS) {
            header('X-MW-Output: crypto-only');
        }

        ob_start(static function (string $h) use ($nonce): string {
            // CSV, images, plain text, scripts and other non-HTML output pass through unchanged. JSON is only encrypted.
            $type = MiddlewareUtils::responseType();
            if ($type !== 'text/html' && $type !== 'application/json') return $h;

            // 1. Apply CSP nonce & inline attribute refactoring when ENABLE_OUTPUT_CSP === true
            if (ENABLE_OUTPUT_CSP && $type === 'text/html') {
                try {
                    $h = self::applyCspTransform($h, $nonce);
                } catch (RuntimeException $e) {
                    return self::internalError('CSP rewrite', $e); // The unchanged page would bypass the CSP rewrite
                }
            }

            // 2. Apply outbound payload encryption & inject ui_telemetry.js when ENABLE_PAYLOAD_CRYPTO === true
            if (ENABLE_PAYLOAD_CRYPTO) {
                try {
                    $h = CryptoMiddleware::transformOutbound($h, $nonce);
                } catch (RuntimeException $e) {
                    return self::internalError('Payload encryption', $e); // The unchanged page would show protected values
                }
            }

            return $h;
        });
    }

    /**
     * Replaces the page with a short message. The visitor sees only a reference and the time; the reason and the
     * address are in the PHP error log under the same reference.
     */
    private static function internalError(string $stage, RuntimeException $e): string
    {
        $ref = strtoupper(bin2hex(random_bytes(4)));
        error_log("{$stage} failed for " . ($_SERVER['REQUEST_URI'] ?? '-') . " (reference {$ref}): " . $e->getMessage());
        http_response_code(500);
        header('Content-Type: text/plain; charset=UTF-8');
        header_remove('Content-Length');
        return "Internal error. Please contact the site administrator with reference {$ref} and the time "
             . gmdate('Y-m-d H:i:s') . " UTC.\n";
    }

    private static function applyCspTransform(string $h, string $nonce): string
    {
        if (trim($h) === '') {
            return $h;
        }

        $css = [];
        $ci  = 0;
        $h   = MiddlewareUtils::regexResult(preg_replace_callback(
            '/<([a-zA-Z0-9:-]+)([^>]*?)\bstyle\s*=\s*(["\'])(.*?)\3([^>]*?)>/is',
            static function (array $m) use (&$css, &$ci): string {
                if (trim($m[4]) === '') return $m[0];
                $c = 'csp-s-' . (++$ci);
                $css[] = ".{$c} { {$m[4]} }";
                $a = preg_match('/\bclass\s*=\s*(["\'])(.*?)\1/i', "{$m[2]} {$m[5]}")
                    ? MiddlewareUtils::regexResult(preg_replace('/\bclass\s*=\s*(["\'])(.*?)\1/i', "class=$1$2 {$c}$1", "{$m[2]} {$m[5]}", 1))
                    : " class=\"{$c}\" {$m[2]} {$m[5]}";
                return "<{$m[1]}{$a}>";
            },
            $h
        ));

        if ($css) {
            $overrides = "[style*=\"display: block\"], [style*=\"display:block\"] { display: block !important; }\n"
                       . "[style*=\"display: inline\"], [style*=\"display:inline\"] { display: inline !important; }\n"
                       . "[style*=\"display: flex\"], [style*=\"display:flex\"] { display: flex !important; }\n"
                       . "[style*=\"visibility: visible\"], [style*=\"visibility:visible\"] { visibility: visible !important; }\n";
            $block = "<style nonce=\"{$nonce}\">\n" . $overrides . implode("\n", $css) . "\n</style>\n</head>";
            // A callback inserts the styles literally; in a replacement string, "$1" and "\\1" would be expanded
            $h = MiddlewareUtils::regexResult(preg_replace_callback('/<\/head>/i', static fn(): string => $block, $h, 1));
        }

        // Every on* attribute of a tag (onclick, oninput, onload ...) is moved into one nonce script. The tag is read
        // attribute by attribute, so data-onclick or text inside another attribute's value is never taken for a handler.
        $ev = [];
        $ei = 0;
        $h  = MiddlewareUtils::regexResult(preg_replace_callback(
            '/<([a-zA-Z][a-zA-Z0-9:-]*+)((?:\s++' . self::ATTRIBUTE . ')*+)(?<end>\s*+\/?>)/',
            static function (array $m) use (&$ev, &$ei): string {
                if (stripos($m[2], 'on') === false) return $m[0];
                $events = [];
                $attrs  = MiddlewareUtils::regexResult(preg_replace_callback(
                    '/\s++' . self::ATTRIBUTE . '/',
                    static function (array $a) use (&$events): string {
                        if (!preg_match('/^on[a-z]+$/i', $a[1])) return $a[0];
                        $value = $a[2] ?? '';
                        if ($value !== '' && ($value[0] === '"' || $value[0] === "'")) $value = substr($value, 1, -1);
                        $code  = trim(html_entity_decode($value, ENT_QUOTES | ENT_HTML5, 'UTF-8'));
                        $event = strtolower(substr($a[1], 2));
                        if ($code !== '' && !isset($events[$event])) $events[$event] = $code; // Browsers use the first
                        return '';
                    },
                    $m[2]
                ));
                if (!$events) return $m[0];
                $id     = 'csp-e-' . (++$ei);
                $isPage = in_array(strtolower($m[1]), ['body', 'frameset'], true);
                foreach ($events as $event => $code) {
                    // <body onload>, onresize and the like belong to the window, as in the browser
                    $ev[] = ['id' => $id, 'e' => $event, 'c' => $code, 'w' => $isPage && in_array($event, self::WINDOW_EVENTS, true)];
                }
                return "<{$m[1]}{$attrs} data-csp-evt=\"{$id}\"{$m['end']}";
            },
            $h
        ));

        // Stamp the page's own tags first. Generated handler code is added afterwards, so it is never re-scanned.
        $h = MiddlewareUtils::regexResult(preg_replace('/<script(?![^>]*\bnonce=)([^>]*)>/i', "<script nonce=\"{$nonce}\"$1>", $h));
        $h = MiddlewareUtils::regexResult(preg_replace('/<style(?![^>]*\bnonce=)([^>]*)>/i', "<style nonce=\"{$nonce}\"$1>", $h));

        if ($ev) {
            $js = ["<script nonce=\"{$nonce}\">document.addEventListener('DOMContentLoaded',function(){"];
            foreach ($ev as $b) {
                $code = self::escapeForScriptBlock($b['c']);
                $target = $b['w'] ? 'window' : "document.querySelector('[data-csp-evt=\"{$b['id']}\"]')";
                $js[] = "var e={$target};if(e)e.addEventListener('{$b['e']}',function(v){if((function(event){{$code}\n}).call(this,v)===false)v.preventDefault();});";
            }
            $js[] = "});</script>\n</body>";
            $block = implode("\n", $js);
            // A callback inserts the code literally; in a replacement string, "$1" and "\1" would be expanded.
            $h = MiddlewareUtils::regexResult(preg_replace_callback('/<\/body>/i', static fn(): string => $block, $h, 1));
        }

        return $h;
    }

    /**
     * Handler code was decoded from an HTML attribute, so escaped user data in it may now hold a real
     * "</script>", "</body>" or "<!--", which would end the script block or be taken for page markup.
     * The added backslash has no effect on the value of a JavaScript string.
     */
    private static function escapeForScriptBlock(string $code): string
    {
        return str_replace(['</', '<!--'], ['<\\/', '<\\!--'], $code);
    }
}
