<?php
declare(strict_types=1);

final class CryptoMiddleware
{
    /** The method the browser really used; a GET form sent as POST shows up as GET in $_SERVER. */
    private static string $sentMethod = 'GET';

    public static function handleInbound(): void
    {
        self::$sentMethod = (string)($_SERVER['REQUEST_METHOD'] ?? 'GET');
        if (!ENABLE_PAYLOAD_CRYPTO || PHP_SAPI === 'cli') {
            if (DEBUG_HEADERS && !headers_sent()) header('X-App-Mode: std');
            return;
        }
        if (session_status() === PHP_SESSION_NONE) {
            if (SESSION_NAME !== session_name()) session_name(SESSION_NAME);
            session_start(['cookie_secure' => SESSION_COOKIE_SECURE, 'cookie_httponly' => true, 'cookie_samesite' => 'Strict']);
        }
        if (DEBUG_HEADERS && !headers_sent()) header('X-App-Mode: enh');

        if (($_GET[CRYPTO_BOOT_PARAM] ?? '') === '1') {
            if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST') self::acceptSessionKey();
            self::serveBootstrapInfo();
        }

        self::unpackQuery(); // For every method: a form on a search result page posts back to the same URL
        if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST' && self::unpackRequestBody()) {
            return;
        }
        // Any method: a GET or PUT can carry a plaintext body too
        if (CRYPTO_REQUIRE_ENCRYPTED && self::hasRequestBody()) {
            self::reject('plaintext body');
        }
    }

    /** Decrypts the _p envelope into the request data. Returns false when the body holds no envelope. */
    private static function unpackRequestBody(): bool
    {
        if (stripos((string)($_SERVER['CONTENT_TYPE'] ?? ''), 'application/json') !== false) {
            $raw = json_decode((string)file_get_contents('php://input'), true);
            if (!is_array($raw) || !array_key_exists('_p', $raw)) return false;
            if (count($raw) !== 1) self::reject('fields next to _p');

            $inner = self::unpackEnvelope($raw['_p']);
            $data  = $inner['d'];
            if (!is_array($data) || isset($inner['g'])) self::reject('JSON body is not an object or array');
            $GLOBALS['MW_JSON_BODY'] = $data;
            return true;
        }

        if (!array_key_exists('_p', $_POST)) return false;
        if (count($_POST) !== 1) self::reject('fields next to _p');

        // Form payloads are the URL-encoded body the browser would have sent, so PHP's own parser
        // rebuilds repeated fields such as items[] exactly as it does for an unencrypted form.
        $inner = self::unpackEnvelope($_POST['_p']);
        $body  = $inner['d'];
        if (!is_string($body)) self::reject('form payload is not text');
        if (isset($inner['g'])) {
            self::restoreGetForm($body);
            return true;
        }
        parse_str($body, $fields);
        unset($_POST['_p'], $_REQUEST['_p']);
        $_POST    = $fields;
        $_REQUEST = array_replace($_REQUEST, $fields);
        return true;
    }

    /** GET forms with a protected field, such as a search by PAN, arrive as ?_p=<envelope>. */
    private static function unpackQuery(): void
    {
        $env = $_GET['_p'] ?? null;
        // An envelope is never this short, so a legacy page may keep its own small _p parameter
        if (!is_string($env) || strlen($env) < 100) return;
        if (count($_GET) !== 1) self::reject('parameters next to _p');

        // Reloading a search result is normal, so replay rejection does not apply here
        $inner = self::unpackEnvelope($env, false);
        if (!is_string($inner['d']) || isset($inner['g'])) self::reject('form payload is not text');
        self::setQuery($inner['d']);
    }

    /** CRYPTO_GET_FORMS_AS_POST: makes the request look like the GET request the form asked for. */
    private static function restoreGetForm(string $query): void
    {
        if (!CRYPTO_GET_FORMS_AS_POST || $_FILES) self::reject('GET form sent as POST');
        unset($_REQUEST['_p'], $_SERVER['CONTENT_TYPE'], $_SERVER['CONTENT_LENGTH'], $_SERVER['HTTP_CONTENT_TYPE'], $_SERVER['HTTP_CONTENT_LENGTH']);
        $_POST = [];
        $_SERVER['REQUEST_METHOD'] = 'GET';
        self::setQuery($query);
    }

    /** Replaces the query string everywhere a page may read it. Only PHP sees this; web server logs do not. */
    private static function setQuery(string $query): void
    {
        parse_str($query, $fields);
        $_REQUEST = array_replace($fields, array_diff_key($_REQUEST, $_GET));
        $_GET     = $fields;
        $_SERVER['QUERY_STRING'] = $query;
        if (isset($_SERVER['REQUEST_URI'])) {
            $_SERVER['REQUEST_URI'] = explode('?', (string)$_SERVER['REQUEST_URI'], 2)[0] . '?' . $query;
        }
    }

    private static function hasRequestBody(): bool
    {
        return (int)($_SERVER['CONTENT_LENGTH'] ?? 0) > 0 || !empty($_SERVER['HTTP_TRANSFER_ENCODING']) || $_POST || $_FILES;
    }

    /** The browser only learns that the request was bad; the reason goes to the PHP error log. */
    private static function reject(string $reason): void // Ends the request; "never" needs PHP 8.1
    {
        error_log('CryptoMiddleware rejected a request from ' . ($_SERVER['REMOTE_ADDR'] ?? '-') . ': ' . $reason);
        http_response_code(400);
        header('Content-Type: text/plain; charset=UTF-8');
        exit('Bad request');
    }

    /** The AES key the browser chose for this session, or null before the handshake and after the key expires. */
    private static function sessionKey(): ?string
    {
        $key = base64_decode((string)($_SESSION['ui_s0'] ?? ''), true);
        return is_string($key) && strlen($key) === CRYPTO_AES_KEY_BYTES && self::sessionKeyLifetime() > 0 ? $key : null;
    }

    private static function sessionKeyLifetime(): int
    {
        return (int)($_SESSION['ui_t1'] ?? 0) + CRYPTO_SESSION_MAX_AGE - time();
    }

    /** Lets a page see whether the browser and the server hold the same key, without showing the key. */
    private static function sessionKeyId(): string
    {
        $key = self::sessionKey();
        return $key === null ? '' : substr(hash('sha256', 'id' . $key), 0, 16);
    }

    /** Handshake step 1: public key plus a one-time challenge (server time and random value). */
    private static function serveBootstrapInfo(): void // Ends the request; "never" needs PHP 8.1
    {
        $pubPem = (string)file_get_contents(rtrim(CRYPTO_KEY_DIR, '/') . '/rsa_pub.pem');
        $pubDer = (string)base64_decode((string)preg_replace('/-----(BEGIN|END) PUBLIC KEY-----|\s+/', '', $pubPem));
        $mask   = '';
        if (CRYPTO_OBFUSCATE_PUBKEY && $pubDer !== '') {
            $mask   = random_bytes(32); // Obfuscation only: the mask is sent along and protects nothing
            $pubDer = $pubDer ^ substr(str_repeat($mask, intdiv(strlen($pubDer), 32) + 1), 0, strlen($pubDer));
        }

        $now   = time();
        $nonce = random_bytes(16);
        $open  = array_filter((array)($_SESSION['ui_c0'] ?? []), static fn($t): bool => $now - (int)$t <= CRYPTO_HANDSHAKE_TOLERANCE);
        $open[bin2hex($nonce)] = $now;
        $_SESSION['ui_c0'] = array_slice($open, -5, null, true);

        self::sendJson([
            'f0' => $mask !== '' ? 1 : 0,
            'm0' => base64_encode($mask),
            'r0' => base64_encode($pubDer),
            'c0' => base64_encode($nonce),
            't0' => $now,
            'i0' => self::sessionKeyId(),
            'e0' => max(0, self::sessionKeyLifetime()),
            'kb' => CRYPTO_AES_KEY_BYTES * 8,
        ]);
    }

    /** Handshake step 2: the browser returns its new AES key with the challenge, all encrypted with the public key. */
    private static function acceptSessionKey(): void // Ends the request; "never" needs PHP 8.1
    {
        $raw = json_decode((string)file_get_contents('php://input'), true);
        if (!is_array($raw) || count($raw) !== 1 || !isset($raw['k0'])) self::reject('malformed handshake');

        // Decrypting is the expensive step, so it needs an open challenge, and a failure uses up all of them
        if (empty($_SESSION['ui_c0'])) self::reject('handshake without a challenge');

        $plain = self::rsaUnwrap(self::decodeField($raw['k0']), CRYPTO_AES_KEY_BYTES + 24);
        $key   = substr($plain, 0, CRYPTO_AES_KEY_BYTES);
        $nonce = bin2hex(substr($plain, CRYPTO_AES_KEY_BYTES, 16));
        $time  = unpack('J', substr($plain, -8))[1];

        $issued = $_SESSION['ui_c0'][$nonce] ?? null;
        unset($_SESSION['ui_c0'][$nonce]); // Each challenge works once
        if ($issued === null || $issued !== $time) self::reject('handshake challenge is unknown or already used');
        if (time() - $issued > CRYPTO_HANDSHAKE_TOLERANCE) self::reject('handshake is too old');

        $_SESSION['ui_s0'] = base64_encode($key);
        $_SESSION['ui_t1'] = time();
        unset($_SESSION['ui_n0']);
        self::sendJson(['i0' => self::sessionKeyId()]);
    }

    private static function sendJson(array $data): void // Ends the request; "never" needs PHP 8.1
    {
        header('Content-Type: application/json; charset=UTF-8');
        header('Cache-Control: no-store');
        echo json_encode($data);
        exit;
    }

    private static function rsaUnwrap(string $wrapped, int $length): string
    {
        // RSA output is as long as the key: 2048, 3072 or 4096 bits. Checked before decrypting.
        if (!in_array(strlen($wrapped), [256, 384, 512], true)) self::reject('wrapped key has the wrong length');

        $dir   = rtrim(CRYPTO_KEY_DIR, '/');
        $plain = self::rsaUnwrapWithKey("{$dir}/rsa_priv.pem", $wrapped)
              ?: self::rsaUnwrapWithKey("{$dir}/rsa_priv.prev.pem", $wrapped);
        if ($plain === false || strlen($plain) !== $length) {
            unset($_SESSION['ui_c0']);
            self::reject('wrapped key cannot be decrypted');
        }
        return $plain;
    }

    private static function rsaUnwrapWithKey(string $keyFile, string $encKey): string|false
    {
        if (!is_file($keyFile)) return false;
        if (PHP_VERSION_ID >= 80500) {
            // PHP 8.5 can do OAEP with SHA-256 itself; older versions need the openssl program
            $k = '';
            $isOk = openssl_private_decrypt($encKey, $k, (string)file_get_contents($keyFile), OPENSSL_PKCS1_OAEP_PADDING, CRYPTO_HASH_ALGO);
            return $isOk && $k !== '' ? $k : false;
        }
        $cmd  = sprintf('openssl pkeyutl -decrypt -inkey %s -pkeyopt rsa_padding_mode:oaep -pkeyopt rsa_oaep_md:%s', escapeshellarg($keyFile), escapeshellarg(CRYPTO_HASH_ALGO));
        $proc = proc_open($cmd, [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
        if (!is_resource($proc)) return false;

        fwrite($pipes[0], $encKey);
        fclose($pipes[0]);
        $k = stream_get_contents($pipes[1]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        return (proc_close($proc) === 0 && is_string($k) && $k !== '') ? $k : false;
    }

    /** Strict Base64: a string in canonical form, with the expected decoded length when one is given. */
    private static function decodeField(mixed $value, ?int $length = null): string
    {
        $raw = is_string($value) ? base64_decode($value, true) : false;
        if ($raw === false || $raw === '' || base64_encode($raw) !== $value) self::reject('not canonical Base64');
        if ($length !== null && strlen($raw) !== $length) self::reject('field has the wrong length');
        return $raw;
    }

    /** Returns ['t' => time of sending, 'd' => payload], plus 'g' => 1 for a GET form sent as POST. Any malformed, oversized, undersized or tampered envelope ends in a 400. */
    private static function unpackEnvelope(mixed $b64Env, bool $once = CRYPTO_REJECT_REPLAY): array
    {
        $env = json_decode(self::decodeField($b64Env), true);
        if (!is_array($env) || count($env) !== 3 || !isset($env['n0'], $env['t0'], $env['d0'])) {
            self::reject('malformed envelope');
        }
        $iv   = self::decodeField($env['n0'], CRYPTO_IV_BYTES);
        $tag  = self::decodeField($env['t0'], CRYPTO_TAG_BYTES);
        $data = self::decodeField($env['d0']);

        $key = self::sessionKey();
        if ($key === null) self::reject('no session key');
        $plain = openssl_decrypt($data, self::cipher(), $key, OPENSSL_RAW_DATA, $iv, $tag, 'c2s');
        if ($plain === false) self::reject('wrong key or altered data');

        $inner  = json_decode($plain, true);
        $isForm = is_array($inner) && count($inner) === 3 && ($inner['g'] ?? null) === 1;
        if (!is_array($inner) || (count($inner) !== 2 && !$isForm) || !is_int($inner['t'] ?? null) || !array_key_exists('d', $inner)) {
            self::reject('malformed payload');
        }
        if ($once && !$isForm) self::rejectReplay($env['n0'], $inner['t']);
        return $inner;
    }

    private static function rejectReplay(string $iv, int $sent): void
    {
        $now = time();
        if (abs($now - $sent) > CRYPTO_REQUEST_TOLERANCE) self::reject('request is too old');

        // The IV is random and part of the authenticated message, so it identifies the request
        $seen = array_filter((array)($_SESSION['ui_n0'] ?? []), static fn($t): bool => abs($now - (int)$t) <= CRYPTO_REQUEST_TOLERANCE);
        if (isset($seen[$iv])) self::reject('request was already used');
        $seen[$iv] = $sent;
        $_SESSION['ui_n0'] = $seen;
    }

    private static function cipher(): string
    {
        return 'aes-' . (CRYPTO_AES_KEY_BYTES * 8) . '-gcm';
    }

    /** Matches name="x", name='x' and name=x, but not data-name="x". */
    private static function attributePattern(string $name): string
    {
        return '/(?<![\w-])' . $name . '\s*=\s*(?:"([^"]*)"|\'([^\']*)\'|([^\s"\'>]+))/i';
    }

    private static function attribute(string $attrs, string $name): ?string
    {
        if (!preg_match(self::attributePattern($name), $attrs, $m, PREG_UNMATCHED_AS_NULL)) return null;
        return $m[1] ?? $m[2] ?? $m[3];
    }

    public static function transformOutbound(string $content, string $nonce): string
    {
        if (!ENABLE_PAYLOAD_CRYPTO) return $content;
        $key = self::sessionKey(); // null = no handshake yet: protected values are left empty

        $type = MiddlewareUtils::responseType();
        if ($type === 'application/json') {
            return $key === null ? self::blankJson($content) : (string)json_encode(['_p' => self::packAesGcm($key, $content)]);
        }
        if ($type !== 'text/html') return $content; // CSV, images, plain text and scripts are never changed

        $content = MiddlewareUtils::regexResult(preg_replace_callback(
            '/<input\b([^>]*?)>/is',
            static function (array $m) use ($key): string {
                $attrs = $m[1];
                $name  = self::attribute($attrs, 'name');
                if ($name === null) return $m[0];
                $name = MiddlewareUtils::regexResult(preg_replace('/\[[^\]]*\]$/', '', $name)); // phone[] and phone[0] are protected like phone
                if (!in_array($name, CRYPTO_SENSITIVE_FIELDS, true)) return $m[0];
                $attrs = ' data-ui-p' . $attrs; // Tells the script that a form with this field must be encrypted, also for GET
                $value = (string)self::attribute($attrs, 'value');
                if ($value === '') return "<input{$attrs}>";

                $plainVal = html_entity_decode($value, ENT_QUOTES | ENT_HTML5, 'UTF-8');
                $encVal   = $key === null ? '' : self::packAesGcm($key, $plainVal);
                $attrs    = MiddlewareUtils::regexResult(preg_replace(self::attributePattern('value'), 'value="" data-ui-v="' . $encVal . '"', $attrs, 1));
                return "<input{$attrs}>";
            },
            $content
        ));

        // A page fragment loaded by AJAX has no </body>: its fields are filled by the script already in the page
        if (stripos($content, '</body>') === false) return $content;
        if (SHOW_JAVASCRIPT_NOTICE) $content = self::addJavaScriptNotice($content, $nonce);

        $scriptSrc = htmlspecialchars(self::clientScriptUrl(), ENT_QUOTES, 'UTF-8');
        // The script compares the key ID with its own, and reloads only pages that were requested with GET
        $state     = sprintf('data-i="%s" data-t="%d" data-g="%d" data-p="%d" data-n="%d"', self::sessionKeyId(), time(), self::$sentMethod === 'GET' ? 1 : 0, CRYPTO_GET_FORMS_AS_POST ? 1 : 0, SHOW_JAVASCRIPT_NOTICE ? 1 : 0);
        $scriptTag = "<script src=\"{$scriptSrc}\" nonce=\"{$nonce}\" {$state} defer></script>\n</body>";
        return MiddlewareUtils::regexResult(preg_replace_callback('/<\/body>/i', static fn(): string => $scriptTag, $content, 1));
    }

    /**
     * A relative CRYPTO_CLIENT_SCRIPT would point into the folder of each page, such as /admin/ui_telemetry.js.
     * So the file is looked for next to the page and then in each parent folder up to the web root.
     */
    private static function clientScriptUrl(): string
    {
        $file = CRYPTO_CLIENT_SCRIPT;
        if ($file === '' || $file[0] === '/' || preg_match('~^[a-z][a-z0-9+.-]*:~i', $file)) return $file;

        $dir  = dirname((string)($_SERVER['SCRIPT_FILENAME'] ?? ''));
        $url  = str_replace('\\', '/', dirname((string)($_SERVER['SCRIPT_NAME'] ?? '/')));
        $root = realpath((string)($_SERVER['DOCUMENT_ROOT'] ?? ''));
        for ($i = 0; $i < 20 && is_dir($dir); $i++) {
            if (is_file("{$dir}/{$file}")) return rtrim($url, '/') . '/' . $file;
            if ($url === '/' || $url === '.' || $url === '' || realpath($dir) === $root) break;
            $dir = dirname($dir);
            $url = str_replace('\\', '/', dirname($url));
        }
        return '/' . $file; // Not found: the web root is the most likely place
    }

    /** Browsers show <noscript> content only when JavaScript is off. Page fragments without a <body> tag are left alone. */
    private static function addJavaScriptNotice(string $html, string $nonce): string
    {
        $effect = CRYPTO_REQUIRE_ENCRYPTED
            ? 'Forms on this page will be rejected'
            : 'Forms on this page would be sent without this protection';
        $notice = "\n<noscript><style nonce=\"{$nonce}\">.mw-js-notice{margin:0 0 12px;padding:12px 16px;background:#b91c1c;color:#fff;font:bold 16px/1.4 sans-serif}</style>"
                . '<div class="mw-js-notice" role="alert">JavaScript is required. This site encrypts forms and personal data, and that feature does not work while JavaScript is turned off. '
                . "{$effect}, and some fields, such as email or phone, may be shown empty. Please turn on JavaScript and reload the page before you submit anything.</div></noscript>";
        return MiddlewareUtils::regexResult(preg_replace_callback(
            '/<body\b(?:[^>"\']|"[^"]*"|\'[^\']*\')*>/i',
            static fn(array $m): string => $m[0] . $notice,
            $html,
            1
        ));
    }

    /** Empties protected fields in a JSON response. Other JSON is returned exactly as the application wrote it. */
    private static function blankJson(string $json): string
    {
        $blanked = 0;
        $walk = static function (mixed $v) use (&$walk, &$blanked): mixed {
            if (!is_array($v) && !is_object($v)) return $v;
            foreach ($v as $name => $item) {
                $isProtected = in_array($name, CRYPTO_SENSITIVE_FIELDS, true) && $item !== null && $item !== '';
                if ($isProtected) $blanked++;
                $new = $isProtected ? '' : $walk($item);
                if (is_array($v)) $v[$name] = $new; else $v->{$name} = $new;
            }
            return $v;
        };
        $data = $walk(json_decode($json));
        return $blanked > 0 ? (string)json_encode($data, JSON_PRESERVE_ZERO_FRACTION) : $json;
    }

    private static function packAesGcm(string $key, string $plaintext): string
    {
        $n0 = random_bytes(CRYPTO_IV_BYTES);
        $t0 = '';
        $d0 = openssl_encrypt($plaintext, self::cipher(), $key, OPENSSL_RAW_DATA, $n0, $t0, 's2c', CRYPTO_TAG_BYTES);
        return base64_encode((string)json_encode([
            'n0' => base64_encode($n0),
            't0' => base64_encode($t0),
            'd0' => base64_encode((string)$d0),
        ]));
    }
}
