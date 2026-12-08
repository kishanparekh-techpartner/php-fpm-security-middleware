<?php
declare(strict_types=1);

final class CryptoMiddleware
{
    public static function handleInbound(): void
    {
        if (!ENABLE_PAYLOAD_CRYPTO || PHP_SAPI === 'cli') {
            if (DEBUG_HEADERS && !headers_sent()) header('X-App-Mode: std');
            return;
        }
        if (session_status() === PHP_SESSION_NONE) {
            session_start(['cookie_httponly' => true, 'cookie_samesite' => 'Strict']);
        }
        if (DEBUG_HEADERS && !headers_sent()) header('X-App-Mode: enh');

        if (($_GET[CRYPTO_BOOT_PARAM] ?? '') === '1') {
            self::serveBootstrapInfo();
        }

        if (empty($_SESSION['ui_s0']) || strlen(base64_decode((string)$_SESSION['ui_s0'], true) ?: '') !== CRYPTO_AES_KEY_BYTES) {
            $_SESSION['ui_s0'] = base64_encode(random_bytes(CRYPTO_AES_KEY_BYTES));
        }

        $ct = (string)($_SERVER['CONTENT_TYPE'] ?? '');
        if ($_SERVER['REQUEST_METHOD'] === 'POST') {
            if (stripos($ct, 'application/json') !== false) {
                $raw = json_decode((string)file_get_contents('php://input'), true);
                if (is_array($raw) && isset($raw['_p'])) {
                    $dec = self::unpackEnvelope((string)$raw['_p']);
                    $GLOBALS['MW_JSON_BODY'] = is_array($dec) ? $dec : [];
                }
            } elseif (isset($_POST['_p']) && is_string($_POST['_p'])) {
                $dec = self::unpackEnvelope($_POST['_p']);
                if (is_array($dec)) {
                    unset($_POST['_p'], $_REQUEST['_p']);
                    foreach ($dec as $k => $v) {
                        $_POST[$k]    = $v;
                        $_REQUEST[$k] = $v;
                    }
                }
            }
        }
    }

    private static function serveBootstrapInfo(): never
    {
        $pubPem = (string)file_get_contents(rtrim(CRYPTO_KEY_DIR, '/') . '/rsa_pub.pem');
        $pubDer = base64_decode((string)preg_replace('/-----(BEGIN|END) PUBLIC KEY-----|\s+/', '', $pubPem));
        $s0     = base64_decode((string)($_SESSION['ui_s0'] ?? ''));

        if (CRYPTO_OBFUSCATE_PUBKEY && $s0 !== '') {
            $xored = '';
            $sLen  = strlen($s0);
            for ($i = 0, $len = strlen($pubDer); $i < $len; $i++) {
                $xored .= $pubDer[$i] ^ $s0[$i % $sLen];
            }
            $outPub = base64_encode($xored);
        } else {
            $outPub = base64_encode($pubDer);
        }

        header('Content-Type: application/json; charset=UTF-8');
        echo json_encode([
            'f0' => CRYPTO_OBFUSCATE_PUBKEY ? 1 : 0,
            'r0' => $outPub,
            's0' => base64_encode($s0),
            'kb' => CRYPTO_AES_KEY_BYTES * 8,
            'ib' => CRYPTO_IV_BYTES,
            'tb' => CRYPTO_TAG_BYTES * 8,
        ]);
        exit;
    }

    private static function rsaUnwrapWithKey(string $keyFile, string $encKey): string|false
    {
        if (!is_file($keyFile)) return false;
        $cmd  = sprintf('openssl pkeyutl -decrypt -inkey %s -pkeyopt rsa_padding_mode:oaep -pkeyopt rsa_oaep_md:%s', escapeshellarg($keyFile), escapeshellarg(CRYPTO_HASH_ALGO));
        $proc = proc_open($cmd, [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
        if (!is_resource($proc)) return false;

        fwrite($pipes[0], $encKey);
        fclose($pipes[0]);
        $k = stream_get_contents($pipes[1]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        return (proc_close($proc) === 0 && strlen((string)$k) === CRYPTO_AES_KEY_BYTES) ? $k : false;
    }

    private static function unpackEnvelope(string $b64Env): ?array
    {
        $env = json_decode((string)base64_decode($b64Env, true), true);
        if (!is_array($env) || empty($env['k0']) || empty($env['n0']) || empty($env['t0']) || empty($env['d0'])) {
            http_response_code(400);
            exit('Bad request format');
        }

        $dir    = rtrim(CRYPTO_KEY_DIR, '/');
        $encKey = (string)base64_decode($env['k0'], true);
        $k      = self::rsaUnwrapWithKey("{$dir}/rsa_priv.pem", $encKey)
               ?: self::rsaUnwrapWithKey("{$dir}/rsa_priv.prev.pem", $encKey);

        if ($k === false) {
            http_response_code(400);
            exit('Handshake error');
        }

        $cipher = 'aes-' . (CRYPTO_AES_KEY_BYTES * 8) . '-gcm';
        $plain  = openssl_decrypt(
            (string)base64_decode($env['d0'], true),
            $cipher,
            $k,
            OPENSSL_RAW_DATA,
            (string)base64_decode($env['n0'], true),
            (string)base64_decode($env['t0'], true)
        );
        if ($plain === false) {
            http_response_code(400);
            exit('Integrity check failed');
        }
        $data = json_decode($plain, true);
        return is_array($data) ? $data : null;
    }

    public static function transformOutbound(string $content, string $nonce): string
    {
        if (!ENABLE_PAYLOAD_CRYPTO || empty($_SESSION['ui_s0'])) return $content;
        $s0 = base64_decode((string)$_SESSION['ui_s0']);

        foreach (headers_list() as $h) {
            if (stripos($h, 'Content-Type:') === 0 && stripos($h, 'application/json') !== false) {
                return (string)json_encode(['_p' => self::packAesGcm($s0, $content)]);
            }
        }

        $content = (string)preg_replace_callback(
            '/<input\b([^>]*?)>/is',
            static function (array $m) use ($s0): string {
                $attrs = $m[1];
                if (!preg_match('/\bname\s*=\s*(["\'])([^"\']+)\1/i', $attrs, $nm)) return $m[0];
                if (!in_array($nm[2], CRYPTO_SENSITIVE_FIELDS, true)) return $m[0];
                if (!preg_match('/\bvalue\s*=\s*(["\'])(.*?)\1/is', $attrs, $vm) || $vm[2] === '') return $m[0];

                $plainVal = html_entity_decode($vm[2], ENT_QUOTES | ENT_HTML5, 'UTF-8');
                $encVal   = self::packAesGcm($s0, $plainVal);
                $attrs    = (string)preg_replace('/\bvalue\s*=\s*(["\'])(.*?)\1/is', 'value="" data-ui-v="' . $encVal . '"', $attrs, 1);
                return "<input{$attrs}>";
            },
            $content
        );

        $scriptSrc = htmlspecialchars(CRYPTO_CLIENT_SCRIPT, ENT_QUOTES, 'UTF-8');
        $scriptTag = "<script src=\"{$scriptSrc}\" nonce=\"{$nonce}\" defer></script>\n</body>";
        return stripos($content, '</body>') !== false
            ? (string)preg_replace('/<\/body>/i', $scriptTag, $content, 1)
            : $content . "\n" . $scriptTag;
    }

    private static function packAesGcm(string $key, string $plaintext): string
    {
        $cipher = 'aes-' . (CRYPTO_AES_KEY_BYTES * 8) . '-gcm';
        $n0     = random_bytes(CRYPTO_IV_BYTES);
        $t0     = '';
        $d0     = openssl_encrypt($plaintext, $cipher, $key, OPENSSL_RAW_DATA, $n0, $t0, '', CRYPTO_TAG_BYTES);
        return base64_encode((string)json_encode([
            'n0' => base64_encode($n0),
            't0' => base64_encode($t0),
            'd0' => base64_encode((string)$d0),
        ]));
    }
}
