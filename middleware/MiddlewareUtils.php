<?php
declare(strict_types=1);

/**
 * Small helpers that middleware classes and legacy pages can use.
 * The long name is deliberate: this file is loaded before every page, and legacy code may have its own Utils class.
 */
final class MiddlewareUtils
{
    /** Most specific first: Edge, Samsung Internet and Opera also call themselves Chrome, and Chrome also says Safari. */
    private const BROWSERS = [
        'Opera Mini'       => '~Opera Mini/(\d{1,4})(?!\d)~',
        'Opera'            => '~(?:OPR|OPT)/(\d{1,4})(?!\d)~',
        'Edge'             => '~Edg(?:e|A|iOS)?/(\d{1,4})(?!\d)~',
        'Samsung Internet' => '~SamsungBrowser/(\d{1,4})(?!\d)~',
        'UC Browser'       => '~UC ?Browser/(\d{1,4})(?!\d)~',
        'Firefox'          => '~(?:Firefox|FxiOS)/(\d{1,4})(?!\d)~',
        'Android WebView'  => '~; wv\).*Chrome/(\d{1,4})(?!\d)~',
        'Chrome'           => '~(?:Chrome|CriOS)/(\d{1,4})(?!\d)~',
        'Safari'           => '~Version/(\d{1,4}(?:\.\d{1,4})?)(?!\d).*Safari/~',
    ];

    private const SYSTEMS = [
        'iPhone' => 'iPhone|iPod', 'iPad' => 'iPad', 'Android' => 'Android', 'Windows' => 'Windows',
        'ChromeOS' => 'CrOS', 'macOS' => 'Macintosh', 'Linux' => 'Linux',
    ];

    /**
     * Browser name, version, system and device type, for display and logs. Never use it for a security decision:
     * the client chooses what it sends. An iPad normally reports itself as a Mac, so it shows as macOS, Desktop.
     *
     * @return array{name: string, version: string, system: string, device: string} Holds only known names and digits
     */
    public static function browserInfo(?string $userAgent = null): array
    {
        $ua   = substr($userAgent ?? (string)($_SERVER['HTTP_USER_AGENT'] ?? ''), 0, 1000);
        $info = ['name' => 'Unknown browser', 'version' => '', 'system' => 'unknown system', 'device' => 'Desktop'];

        foreach (self::BROWSERS as $name => $pattern) {
            if (preg_match($pattern, $ua, $m)) {
                $info['name']    = $name;
                $info['version'] = $m[1];
                break;
            }
        }
        foreach (self::SYSTEMS as $system => $pattern) {
            if (preg_match("~{$pattern}~", $ua)) {
                $info['system'] = $system;
                break;
            }
        }

        // Apps on iPhone and iPad that show web pages, such as WhatsApp, often send no browser name
        if ($info['version'] === '' && in_array($info['system'], ['iPhone', 'iPad'], true)) $info['name'] = 'In-app browser';

        if ($info['system'] === 'iPad') {
            $info['device'] = 'Tablet';
        } elseif (preg_match('~Mobi|iPhone|iPod|Opera Mini~', $ua)) {
            $info['device'] = 'Mobile';
        } elseif ($info['system'] === 'Android') {
            $info['device'] = 'Tablet';
        }
        return $info;
    }

    /** The media type of the response, such as "text/html", in lower case. PHP sends default_mimetype when the page set none. */
    public static function responseType(): string
    {
        $type = (string)ini_get('default_mimetype');
        foreach (headers_list() as $h) {
            if (stripos($h, 'Content-Type:') === 0) $type = substr($h, 13);
        }
        return strtolower(trim(explode(';', $type)[0]));
    }

    /**
     * preg_replace() and preg_replace_callback() return null when PCRE hits its backtracking or recursion limit.
     * A (string) cast would turn that into an empty page, so this throws instead.
     */
    public static function regexResult(?string $result): string
    {
        if ($result === null) throw new RuntimeException('regular expression failed: ' . preg_last_error_msg());
        return $result;
    }

    /** One line for a page, such as "Chrome 143 on Android (Mobile)". */
    public static function browserLabel(?string $userAgent = null): string
    {
        $b = self::browserInfo($userAgent);
        return trim("{$b['name']} {$b['version']}") . " on {$b['system']} ({$b['device']})";
    }
}
