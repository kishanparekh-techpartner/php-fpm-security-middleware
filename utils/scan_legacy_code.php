<?php
declare(strict_types=1);

/**
 * Offline scan of legacy pages for code that needs a look before the middleware is switched on.
 * It only reads files and never runs them.
 *
 *   php -d short_open_tag=1 utils/scan_legacy_code.php <file-or-folder> [...]
 *
 * Checks:
 *   style  inline style="..." attributes, which ResponseCspFilter moves into a page-level <style> block
 *   input  filter_input() and similar calls on GET or POST data, and php://input. PHP gives these the
 *          original request, so they see only the encrypted _p value
 *   output flush(), ob_flush(), ob_end_flush() and similar calls, and a Content-Length header set by the
 *          page. The middleware rewrites the page when output is flushed, so an early flush adds the script
 *          tag more than once, and a fixed Content-Length cuts the rewritten page short.
 *          See STA-10 in reviews/review-20261216.md
 *
 * Levels:
 *   HIGH   request data ($_GET, $_POST, $_REQUEST, $_COOKIE, $_SERVER, $_FILES) is inside a style
 *   CHECK  another PHP value is inside a style; find out where that value comes from
 *   BREAK  will not work with the middleware: one of the input or output calls above, or a fixed style text
 *          that the rewrite cannot carry over ({ or }, or an HTML entity such as &quot;). For output in a
 *          download or export script, adding the script to CSP_BYPASS_SCRIPTS is enough
 *
 * In styles, numeric casts and intval()/floatval()/count() are treated as safe. Not detected: styles
 * built entirely in a variable and printed as an attribute list, and styles set from JavaScript.
 *
 * To add a check, write a function that takes the source and returns [line, level, text] rows,
 * and list it in CHECKS.
 *
 * Exit code: 0 = nothing found, 1 = findings, 2 = usage or read error.
 */

const CHECKS       = ['style' => 'checkInlineStyles', 'input' => 'checkRawInput', 'output' => 'checkEarlyOutput'];
const FLUSH_CALLS  = ['flush', 'ob_flush', 'ob_end_flush', 'ob_get_flush', 'ob_implicit_flush'];
const STA10        = 'see STA-10 in reviews/review-20261216.md';
const EXTENSIONS   = ['php', 'phtml', 'inc', 'html', 'htm', 'tpl'];
const SKIP_FOLDERS = ['.git', 'vendor', 'node_modules'];
const SAFE_CALLS   = ['intval', 'floatval', 'count'];
const REQUEST_DATA = '/\$_(GET|POST|REQUEST|COOKIE|SERVER|FILES)\b|\bmw_get_json_body\b/';

// A PHP value inside the rebuilt HTML is written as: \x01 label \x02
const MARK = "\x01";
const END  = "\x02";

/** One run of output text, with the source line of every piece. */
final class Stream
{
    public string $text = '';
    /** @var array<int, array{int, int}> [offset in $text, source line] */
    private array $lines = [];

    public function __construct(public string $call = '', public bool $isValue = false, public bool $safe = false) {}

    public function add(string $s, int $line): void
    {
        $this->lines[] = [strlen($this->text), $line];
        $this->text   .= $s;
    }

    public function lineAt(int $offset): int
    {
        $found = [0, 1];
        foreach ($this->lines as $l) {
            if ($l[0] > $offset) break;
            $found = $l;
        }
        return $found[1] + substr_count($this->text, "\n", $found[0], $offset - $found[0]);
    }

    /** Labels of the PHP values seen in this run. */
    public function labels(): string
    {
        preg_match_all('/\x01([^\x02]*)\x02/', $this->text, $m);
        return implode(', ', array_unique($m[1]));
    }
}

/**
 * Rebuilds the HTML a file prints: literal text stays, PHP values become marks.
 * Call arguments are separate runs, so their quotes cannot be mistaken for attribute quotes.
 *
 * @return Stream[]
 */
function rebuildOutput(string $source): array
{
    $done   = [];
    $stack  = [new Stream()];
    $prev   = null;   // previous token that is not whitespace or a comment
    $isSafe = false;  // a numeric cast applies to the next value
    $line   = 1;

    foreach (token_get_all($source) as $t) {
        [$id, $s] = is_array($t) ? $t : [null, $t];
        if (is_array($t)) $line = $t[2];
        if (in_array($id, [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], true)) continue;
        $top = $stack[count($stack) - 1];

        if ($id === T_INLINE_HTML) {
            $top->add($s, $line);
        } elseif ($id === T_CONSTANT_ENCAPSED_STRING) {
            $top->add(markPlaceholders(stripslashes(substr($s, 1, -1))), $line);
        } elseif ($id === T_ENCAPSED_AND_WHITESPACE) {
            $top->add(markPlaceholders(stripslashes($s)), $line);
        } elseif ($id === T_INT_CAST || $id === T_DOUBLE_CAST) {
            $isSafe = true;
        } elseif ($id === T_VARIABLE || $id === T_STRING_VARNAME) {
            if (!$isSafe) $top->add(MARK . $s . END, $line);
            $isSafe = false;
        } elseif ($s === '(') {
            $name   = $prev !== null && in_array($prev[0], [T_STRING, T_NAME_QUALIFIED, T_NAME_FULLY_QUALIFIED], true) ? $prev[1] : '';
            $isTest = $prev !== null && in_array($prev[0], [T_IF, T_ELSEIF, T_FOR, T_FOREACH, T_WHILE, T_SWITCH, T_ISSET, T_EMPTY], true);
            if ($name !== '' || $isTest) {
                $safe    = $isSafe || in_array(strtolower(ltrim($name, '\\')), SAFE_CALLS, true);
                $stack[] = new Stream($name, $name !== '', $safe);
                $isSafe  = false;
            } else {
                $stack[] = $top; // plain grouping: same run
            }
        } elseif ($s === '[') {
            $stack[] = new Stream(); // array key: not output
        } elseif (($s === ')' || $s === ']') && count($stack) > 1) {
            $closed = array_pop($stack);
            $parent = $stack[count($stack) - 1];
            if ($closed !== $parent) {
                $done[] = $closed;
                if ($closed->isValue && !$closed->safe) {
                    $parent->add(MARK . $closed->call . '(' . $closed->labels() . ')' . END, $line);
                }
            }
        }
        $prev = [$id, $s];
    }

    foreach ($stack as $open) {
        if (!in_array($open, $done, true)) $done[] = $open;
    }
    return $done;
}

/** printf-style placeholders such as %s and %1$s are PHP values too. */
function markPlaceholders(string $s): string
{
    return (string)preg_replace('/%(?:\d+\$)?s/', MARK . '$0' . END, $s);
}

/** @return array<int, array{int, string, string}> [line, level, text] */
function checkInlineStyles(string $source): array
{
    $found = [];
    foreach (rebuildOutput($source) as $run) {
        // Values hold no < or >, so an unclosed quote cannot swallow the rest of the page
        $ok = preg_match_all('/(?<![\w-])style\s*=\s*(?:(["\'])((?:\x01[^\x02]*\x02|(?!\1)[^<>\x01])*+)\1|(\x01[^\x02]*\x02))/i', $run->text, $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE);
        if ($ok === false) throw new RuntimeException('pattern failed: ' . preg_last_error_msg());

        foreach ($m as $hit) {
            $value = $hit[3][0] ?? $hit[2][0];
            $fixed = (string)preg_replace('/\x01[^\x02]*\x02/', '', $value);
            if (preg_match(REQUEST_DATA, $value)) {
                $level = 'HIGH';
            } elseif (str_contains($value, MARK)) {
                $level = 'CHECK';
            } elseif (preg_match('/[{}]|&#?\w+;/', $fixed)) {
                $level = 'BREAK';
            } else {
                continue;
            }
            $shown   = trim((string)preg_replace('/\s+/', ' ', str_replace([MARK, END], ['<?', '?>'], $value)));
            $found[] = [$run->lineAt($hit[0][1]), $level, "style=\"{$shown}\""];
        }
    }
    return $found;
}

/** @return array<int, array{int, string, string}> [line, level, text] */
function checkRawInput(string $source): array
{
    $found  = [];
    $tokens = array_values(array_filter(
        token_get_all($source),
        static fn($t): bool => !is_array($t) || !in_array($t[0], [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], true)
    ));
    foreach ($tokens as $i => $t) {
        if (!is_array($t)) continue;
        [$id, $s, $line] = $t;

        if (in_array($id, [T_CONSTANT_ENCAPSED_STRING, T_ENCAPSED_AND_WHITESPACE], true) && stripos($s, 'php://input') !== false) {
            $found[] = [$line, 'BREAK', 'php://input (use mw_get_json_body() for JSON)'];
            continue;
        }

        $name = strtolower(ltrim($s, '\\'));
        if (!in_array($id, [T_STRING, T_NAME_FULLY_QUALIFIED], true) || !in_array($name, ['filter_input', 'filter_input_array', 'filter_has_var'], true)) continue;
        // Only calls of the PHP function, not methods or declarations with the same name
        $before = $tokens[$i - 1][0] ?? null;
        if (($tokens[$i + 1] ?? null) !== '(' || in_array($before, [T_OBJECT_OPERATOR, T_NULLSAFE_OBJECT_OPERATOR, T_DOUBLE_COLON, T_FUNCTION, T_NEW], true)) continue;

        $arg    = $tokens[$i + 2] ?? null;
        $source = is_array($arg) ? ltrim($arg[1], '\\') : '?';
        if (in_array($source, ['INPUT_COOKIE', 'INPUT_SERVER', 'INPUT_ENV'], true)) continue; // Not changed by the middleware
        $found[] = [$line, 'BREAK', "{$name}({$source}, ...) (use \$_GET or \$_POST with filter_var())"];
    }
    return $found;
}

/**
 * Early flushes and fixed Content-Length headers, which break the rewrite of the whole page (STA-10).
 *
 * @return array<int, array{int, string, string}> [line, level, text]
 */
function checkEarlyOutput(string $source): array
{
    $found  = [];
    $tokens = array_values(array_filter(
        token_get_all($source),
        static fn($t): bool => !is_array($t) || !in_array($t[0], [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], true)
    ));
    foreach ($tokens as $i => $t) {
        if (!is_array($t)) continue;
        [$id, $s, $line] = $t;

        if (in_array($id, [T_CONSTANT_ENCAPSED_STRING, T_ENCAPSED_AND_WHITESPACE], true) && preg_match('/^["\']?\s*Content-Length\s*:/i', $s)) {
            $found[] = [$line, 'BREAK', 'Content-Length header: the rewritten page is longer or shorter (' . STA10 . ')'];
            continue;
        }

        $name = strtolower(ltrim($s, '\\'));
        if (!in_array($id, [T_STRING, T_NAME_FULLY_QUALIFIED], true) || !in_array($name, FLUSH_CALLS, true)) continue;
        // Only calls of the PHP function, not methods or declarations with the same name
        $before = $tokens[$i - 1][0] ?? null;
        if (($tokens[$i + 1] ?? null) !== '(' || in_array($before, [T_OBJECT_OPERATOR, T_NULLSAFE_OBJECT_OPERATOR, T_DOUBLE_COLON, T_FUNCTION, T_NEW], true)) continue;
        $found[] = [$line, 'BREAK', "{$name}(): output sent before the page ends gets the script tag again (" . STA10 . ')'];
    }
    return $found;
}

/** @return iterable<string> */
function listFiles(string $path): iterable
{
    if (is_file($path)) {
        yield $path;
        return;
    }
    $filter = new RecursiveCallbackFilterIterator(
        new RecursiveDirectoryIterator($path, FilesystemIterator::SKIP_DOTS),
        static fn(SplFileInfo $f): bool => $f->isDir()
            ? !in_array($f->getFilename(), SKIP_FOLDERS, true)
            : in_array(strtolower($f->getExtension()), EXTENSIONS, true)
    );
    foreach (new RecursiveIteratorIterator($filter, RecursiveIteratorIterator::LEAVES_ONLY, RecursiveIteratorIterator::CATCH_GET_CHILD) as $f) {
        yield $f->getPathname();
    }
}

if (PHP_SAPI !== 'cli') exit;

$paths = array_slice($argv, 1);
if ($paths === []) {
    fwrite(STDERR, "Usage: php -d short_open_tag=1 utils/scan_legacy_code.php <file-or-folder> [...]\n");
    exit(2);
}
if (!ini_get('short_open_tag')) {
    fwrite(STDERR, "Note: files that open PHP with <? are read as plain HTML. Add -d short_open_tag=1 to include them.\n");
}

$files  = 0;
$failed = false;
$totals = ['HIGH' => 0, 'CHECK' => 0, 'BREAK' => 0];
foreach ($paths as $path) {
    if (!file_exists($path)) {
        fwrite(STDERR, "Not found: {$path}\n");
        $failed = true;
        continue;
    }
    foreach (listFiles($path) as $file) {
        $source = @file_get_contents($file);
        if ($source === false) {
            fwrite(STDERR, "Cannot read: {$file}\n");
            $failed = true;
            continue;
        }
        $files++;
        try {
            $rows = [];
            foreach (CHECKS as $check => $function) {
                foreach ($function($source) as [$line, $level, $text]) $rows[] = [$line, $check, $level, $text];
            }
            sort($rows);
            foreach ($rows as [$line, $check, $level, $text]) {
                $totals[$level]++;
                printf("%-5s  %s:%d  [%s] %s\n", $level, $file, $line, $check, $text);
            }
        } catch (RuntimeException $e) {
            fwrite(STDERR, "Cannot scan {$file}: {$e->getMessage()}\n");
            $failed = true;
        }
    }
}

printf("\n%d files scanned: %d HIGH, %d CHECK, %d BREAK\n", $files, $totals['HIGH'], $totals['CHECK'], $totals['BREAK']);
exit($failed ? 2 : (array_sum($totals) > 0 ? 1 : 0));
