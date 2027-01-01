<?php

namespace WPAVScan;

final class Util
{
    const MAX_FILE_BYTES = 5242880;
    const MAX_SHORT_TAG_PASSES = 256;
    const SHORT_TAG = '/<\?(?!php(?:\s|$)|=|xml\b)/i';
    /** High-precision spam phrases only. Ambiguous words are left out on purpose. */
    const SPAM_TERMS = ['slot gacor', 'pola gacor', 'situs slot', 'agen slot', 'judi online', 'togel online', 'sbobet', 'maxwin', 'buy viagra', 'cheap viagra', 'viagra online', 'buy cialis', 'cheap cialis', 'replica watches'];

    /** Makes attacker-controlled text safe to print: no terminal escapes or bidi tricks. */
    public static function clean(string $text, int $max = 180): string
    {
        $text = preg_replace('/\xE2\x80[\xAA-\xAE]|\xE2\x81[\xA6-\xA9]|\xC2[\x80-\x9F]/', '', $text);
        $text = preg_replace('/[\x00-\x1F\x7F]+/', ' ', (string) $text);
        // In invalid UTF-8 a lone byte such as 0x9B can act as a terminal control sequence.
        if (!preg_match('//u', (string) $text)) {
            $text = preg_replace('/[\x80-\xFF]/', '?', (string) $text);
        }
        $text = trim((string) $text);
        if (strlen($text) > $max) {
            $text = preg_replace('/[\xC2-\xF4][\x80-\xBF]*$/', '', substr($text, 0, $max)) . '...';
        }
        return $text;
    }

    public static function isExecutable(string $path): bool
    {
        return (bool) preg_match('/\.(php[0-9]?|phtml|pht|phar|phps|inc)$/i', $path);
    }

    /** Tokenizes as a server with short tags enabled would, whatever this PHP's own setting is. */
    public static function tokens(string $code): array
    {
        return @token_get_all(self::expandShortTags($code));
    }

    /** Rewrites <? to <?php without changing line numbers, because short_open_tag cannot be set at runtime. */
    public static function expandShortTags(string $code): string
    {
        if (strpos($code, '<?') === false || filter_var(ini_get('short_open_tag'), FILTER_VALIDATE_BOOLEAN)) {
            return $code;
        }
        $done = '';
        $rest = $code;
        for ($pass = 0; $pass < self::MAX_SHORT_TAG_PASSES; $pass++) {
            $offset = 0;
            $cut = null;
            foreach (@token_get_all($rest) as $token) {
                if (is_array($token) && $token[0] === T_HALT_COMPILER) {
                    return $done . $rest;
                }
                $text = is_array($token) ? $token[1] : $token;
                if (is_array($token) && $token[0] === T_INLINE_HTML && preg_match(self::SHORT_TAG, $text, $m, PREG_OFFSET_CAPTURE)) {
                    $cut = $offset + $m[0][1];
                    break;
                }
                $offset += strlen($text);
            }
            if ($cut === null) {
                return $done . $rest;
            }
            $done .= substr($rest, 0, $cut);
            $rest = '<?php ' . substr($rest, $cut + 2);
        }
        return $done . preg_replace(self::SHORT_TAG, '<?php ', $rest);
    }

    /** The plugin or theme folder that contains a path, or null for anything else. */
    public static function componentRoot(string $path): ?string
    {
        return preg_match('#^wp-content/(?:plugins|themes)/[^/]+/#', $path, $m) ? $m[0] : null;
    }

    /**
     * The release a path should be verifiable against: a plugin, a theme, or core.
     * Used to tell "no reference exists" apart from "this file differs from its reference".
     */
    public static function referenceRoot(string $path): ?string
    {
        $component = self::componentRoot($path);
        if ($component !== null) {
            return $component;
        }
        if (preg_match('#^wp-(?:admin|includes)/#', $path)) {
            return 'core/';
        }
        if (strpos($path, '/') === false && in_array(strtolower((string) preg_replace('/\.php$/i', '', $path)), InventoryScanner::CORE_ROOT, true) && strtolower($path) !== 'wp-config.php') {
            return 'core/';
        }
        return null;
    }

    public static function spamTerm(string $text): ?string
    {
        foreach (self::SPAM_TERMS as $term) {
            if (stripos($text, $term) !== false) {
                return $term;
            }
        }
        return null;
    }

    /** True for guard files such as "Silence is golden" that contain no executable code. */
    public static function isInertPhp(string $code): bool
    {
        $allowed = [T_OPEN_TAG, T_CLOSE_TAG, T_WHITESPACE, T_COMMENT, T_DOC_COMMENT, T_EXIT];
        foreach (self::tokens($code) as $token) {
            if (is_array($token)) {
                if (!in_array($token[0], $allowed, true)) {
                    return false;
                }
            } elseif (!in_array($token, [';', '(', ')'], true)) {
                return false;
            }
        }
        return true;
    }

    /** True for a file that only returns literal data, such as a generated *.asset.php manifest. */
    public static function isDataOnlyPhp(string $code): bool
    {
        // The standard direct-access guard does not change what the file does.
        $code = (string) preg_replace('/\bif\s*\(\s*!\s*defined\s*\(\s*[\'"]ABSPATH[\'"]\s*\)\s*\)\s*(?:\{\s*(?:exit|die)\s*(?:\(\s*\))?\s*;(?:\s*\/\/[^\n]*)?\s*\}|(?:exit|die)\s*(?:\(\s*\))?\s*;)/', '', $code, 1);
        $allowed = [T_OPEN_TAG, T_CLOSE_TAG, T_RETURN, T_ARRAY, T_DOUBLE_ARROW, T_CONSTANT_ENCAPSED_STRING, T_LNUMBER, T_DNUMBER];
        $returns = false;
        $previous = null;
        foreach (self::significantTokens($code) as $token) {
            $id = is_array($token) ? $token[0] : $token;
            if ($id === T_RETURN) {
                $returns = true;
            }
            if ($id === T_STRING) {
                if (!in_array(strtolower($token[1]), ['true', 'false', 'null'], true)) {
                    return false;
                }
            } elseif ($id === '(') {
                // Only array( may open a parenthesis, because 'system'('id') is a valid call.
                if ($previous !== T_ARRAY) {
                    return false;
                }
            } elseif (is_array($token) ? !in_array($id, $allowed, true) : !in_array($id, ['[', ']', ')', ',', ';', '-'], true)) {
                return false;
            }
            $previous = $id;
        }
        return $returns;
    }

    /** True when the file exits immediately and the rest is plain data, as in Sucuri's log files. */
    public static function isGuardedData(string $code): bool
    {
        $tokens = self::significantTokens($code);
        if ((is_array($tokens[0] ?? null) ? $tokens[0][0] : null) !== T_OPEN_TAG
            || (is_array($tokens[1] ?? null) ? $tokens[1][0] : null) !== T_EXIT) {
            return false;
        }
        $i = 2;
        if (($tokens[$i] ?? null) === '(') {
            $i++;
            if (is_array($tokens[$i] ?? null) && in_array($tokens[$i][0], [T_LNUMBER, T_CONSTANT_ENCAPSED_STRING], true)) {
                $i++;
            }
            if (($tokens[$i] ?? null) !== ')') {
                return false;
            }
            $i++;
        }
        if (($tokens[$i] ?? null) === ';') {
            $i++;
        } elseif ((is_array($tokens[$i] ?? null) ? $tokens[$i][0] : null) !== T_CLOSE_TAG) {
            return false;
        }
        for ($count = count($tokens); $i < $count; $i++) {
            if (!is_array($tokens[$i]) || !in_array($tokens[$i][0], [T_CLOSE_TAG, T_INLINE_HTML], true)) {
                return false;
            }
        }
        return true;
    }

    private static function significantTokens(string $code): array
    {
        return array_values(array_filter(self::tokens($code), function ($token) {
            return !is_array($token) || !in_array($token[0], [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], true);
        }));
    }

    /**
     * Reads a large file in overlapping pieces that start at a line break where possible.
     *
     * @return \Generator<array{data:string,line:int,php:bool}> line is the number of lines before the piece,
     *                                                         and php is true when it starts inside a PHP block
     */
    public static function windows(string $abs, int $limit, int $size = 2097152, int $overlap = 65536): \Generator
    {
        $in = is_file($abs) && !is_link($abs) ? @fopen($abs, 'rb') : false;
        if ($in === false) {
            return;
        }
        $data = (string) stream_get_contents($in, $size);
        $line = 0;
        $php = false;
        for ($read = strlen($data); $data !== ''; ) {
            yield ['data' => $data, 'line' => $line, 'php' => $php];
            $more = $read < $limit ? (string) stream_get_contents($in, $size - $overlap) : '';
            if ($more === '') {
                break;
            }
            $read += strlen($more);
            $cut = max(0, strlen($data) - $overlap);
            $break = strpos($data, "\n", $cut);
            $cut = $break === false ? $cut : $break + 1;
            $before = substr($data, 0, $cut);
            $open = strrpos($before, '<?');
            $close = strrpos($before, '?>');
            $php = $open === false ? ($close === false ? $php : false) : ($close === false || $open > $close);
            $line += substr_count($before, "\n");
            $data = substr($data, $cut) . $more;
        }
        fclose($in);
    }

    public static function read(string $abs, int $max = self::MAX_FILE_BYTES): ?string
    {
        if (!is_file($abs) || is_link($abs) || !is_readable($abs)) {
            return null;
        }
        $data = @file_get_contents($abs, false, null, 0, $max);
        return $data === false ? null : $data;
    }
}
