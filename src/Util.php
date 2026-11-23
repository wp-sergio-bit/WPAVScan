<?php

namespace WPTriage;

final class Util
{
    const MAX_FILE_BYTES = 5242880;

    /** Makes attacker-controlled text safe to print: no terminal escapes or bidi tricks. */
    public static function clean(string $text, int $max = 180): string
    {
        $text = preg_replace('/\xE2\x80[\xAA-\xAE]|\xE2\x81[\xA6-\xA9]|\xC2[\x80-\x9F]/', '', $text);
        $text = preg_replace('/[\x00-\x1F\x7F]+/', ' ', (string) $text);
        $text = trim((string) $text);
        if (strlen($text) > $max) {
            $text = substr($text, 0, $max) . '...';
        }
        return $text;
    }

    public static function isExecutable(string $path): bool
    {
        return (bool) preg_match('/\.(php[0-9]?|phtml|pht|phar|phps|inc)$/i', $path);
    }

    /** True for guard files such as "Silence is golden" that contain no executable code. */
    public static function isInertPhp(string $code): bool
    {
        $allowed = [T_OPEN_TAG, T_CLOSE_TAG, T_WHITESPACE, T_COMMENT, T_DOC_COMMENT, T_EXIT];
        foreach (@token_get_all($code) as $token) {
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

    public static function read(string $abs, int $max = self::MAX_FILE_BYTES): ?string
    {
        if (!is_file($abs) || is_link($abs) || !is_readable($abs)) {
            return null;
        }
        $data = @file_get_contents($abs, false, null, 0, $max);
        return $data === false ? null : $data;
    }
}
