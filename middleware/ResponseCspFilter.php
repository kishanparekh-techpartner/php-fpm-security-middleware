<?php
declare(strict_types=1);

final class ResponseCspFilter
{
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
            // 1. Apply CSP nonce & inline attribute refactoring when ENABLE_OUTPUT_CSP === true
            if (ENABLE_OUTPUT_CSP) {
                $h = self::applyCspTransform($h, $nonce);
            }

            // 2. Apply outbound payload encryption & inject ui_telemetry.js when ENABLE_PAYLOAD_CRYPTO === true
            if (ENABLE_PAYLOAD_CRYPTO) {
                $h = CryptoMiddleware::transformOutbound($h, $nonce);
            }

            return $h;
        });
    }

    private static function applyCspTransform(string $h, string $nonce): string
    {
        foreach (headers_list() as $x) {
            if (stripos($x, 'Content-Type:') === 0 && stripos($x, 'text/html') === false) {
                return $h;
            }
        }
        if (trim($h) === '') {
            return $h;
        }

        $css = [];
        $ci  = 0;
        $h   = (string)preg_replace_callback(
            '/<([a-zA-Z0-9:-]+)([^>]*?)\bstyle\s*=\s*(["\'])(.*?)\3([^>]*?)>/is',
            static function (array $m) use (&$css, &$ci): string {
                if (trim($m[4]) === '') return $m[0];
                $c = 'csp-s-' . (++$ci);
                $css[] = ".{$c} { {$m[4]} }";
                $a = preg_match('/\bclass\s*=\s*(["\'])(.*?)\1/i', "{$m[2]} {$m[5]}")
                    ? (string)preg_replace('/\bclass\s*=\s*(["\'])(.*?)\1/i', "class=$1$2 {$c}$1", "{$m[2]} {$m[5]}", 1)
                    : " class=\"{$c}\" {$m[2]} {$m[5]}";
                return "<{$m[1]}{$a}>";
            },
            $h
        );

        if ($css) {
            $overrides = "[style*=\"display: block\"], [style*=\"display:block\"] { display: block !important; }\n"
                       . "[style*=\"display: inline\"], [style*=\"display:inline\"] { display: inline !important; }\n"
                       . "[style*=\"display: flex\"], [style*=\"display:flex\"] { display: flex !important; }\n"
                       . "[style*=\"visibility: visible\"], [style*=\"visibility:visible\"] { visibility: visible !important; }\n";
            $h = (string)preg_replace('/<\/head>/i', "<style nonce=\"{$nonce}\">\n" . $overrides . implode("\n", $css) . "\n</style>\n</head>", $h, 1);
        }

        $ev = [];
        $ei = 0;
        foreach (['onclick', 'onchange', 'onsubmit', 'onblur', 'onfocus'] as $e) {
            $h = (string)preg_replace_callback(
                '/<([a-zA-Z0-9:-]+)([^>]*?)\b' . $e . '\s*=\s*(["\'])(.*?)\3([^>]*?)>/is',
                static function (array $m) use ($e, &$ev, &$ei): string {
                    $id   = 'csp-e-' . (++$ei);
                    $ev[] = ['id' => $id, 'e' => substr($e, 2), 'c' => html_entity_decode(trim($m[4]), ENT_QUOTES | ENT_HTML5, 'UTF-8')];
                    return "<{$m[1]}{$m[2]} {$m[5]} data-csp-evt=\"{$id}\">";
                },
                $h
            );
        }

        // Stamp the page's own tags first. Generated handler code is added afterwards, so it is never re-scanned.
        $h = (string)preg_replace('/<script(?![^>]*\bnonce=)([^>]*)>/i', "<script nonce=\"{$nonce}\"$1>", $h);
        $h = (string)preg_replace('/<style(?![^>]*\bnonce=)([^>]*)>/i', "<style nonce=\"{$nonce}\"$1>", $h);

        if ($ev) {
            $js = ["<script nonce=\"{$nonce}\">document.addEventListener('DOMContentLoaded',function(){"];
            foreach ($ev as $b) {
                $code = self::escapeForScriptBlock($b['c']);
                $js[] = "var e=document.querySelector('[data-csp-evt=\"{$b['id']}\"]');if(e)e.addEventListener('{$b['e']}',function(v){if((function(event){{$code}\n}).call(this,v)===false)v.preventDefault();});";
            }
            $js[] = "});</script>\n</body>";
            $block = implode("\n", $js);
            // A callback inserts the code literally; in a replacement string, "$1" and "\1" would be expanded.
            $h = (string)preg_replace_callback('/<\/body>/i', static fn(): string => $block, $h, 1);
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
