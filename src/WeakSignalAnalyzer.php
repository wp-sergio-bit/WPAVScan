<?php

namespace WPAVScan;

/**
 * Hints that are common in malware but also normal in honest code. Used only at level 3.
 * One hint is low. Several different hints in one file are medium, and never more than that.
 */
final class WeakSignalAnalyzer
{
    const COMBINED = 3;
    const DROP_HOSTS = '#(?:pastebin\.com/raw|paste\.ee/r|hastebin\.com/raw|raw\.githubusercontent\.com|gist\.githubusercontent\.com|transfer\.sh|api\.telegram\.org/bot|discord(?:app)?\.com/api/webhooks|\.ngrok(?:-free)?\.(?:io|app)|\.trycloudflare\.com|\.onion\b)#i';
    const IP_URL = '#(?:https?|ftp)://(?!(?:127|10|0|255)\.|192\.168\.|169\.254\.|172\.(?:1[6-9]|2\d|3[01])\.)\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b#i';

    const PHP = [
        'WEAK-ENCODED-DATA' => ['/[\'"](?!data:)[A-Za-z0-9+\/]{600,}={0,2}[\'"]/', 'Long encoded text in PHP code', 'Images and keys are stored this way too. Decode it to see what it holds.'],
        'WEAK-ERRORS-HIDDEN' => ['/@?error_reporting\s*\(\s*0\s*\).{0,400}?(?:set_time_limit|ini_set)\s*\(|(?:set_time_limit|ini_set)\s*\([^)]*\).{0,400}?@?error_reporting\s*\(\s*0\s*\)/s', 'Errors are hidden and limits are changed', 'Webshells start this way, and so do some import and backup tools.'],
        'WEAK-WORLD-WRITABLE' => ['/\bchmod\s*\([^;]{1,200}?,\s*0?o?777\s*\)/i', 'File permissions are set to 0777', 'Anyone on the server can then change the file.'],
        'WEAK-FUNCTION-PROBE' => ['/\bini_get\s*\(\s*[\'"](?:disable_functions|open_basedir|safe_mode)[\'"]/i', 'Code checks which PHP functions are blocked', 'Webshells do this first. Server status pages do it as well.'],
        'WEAK-QUIET-INCLUDE' => ['/@\s*(?:include|require)(?:_once)?\s*\(?\s*\$/i', 'A variable file is included with errors hidden', 'Loaders hide a missing payload this way.'],
        'WEAK-EXTRACT-REQUEST' => ['/\bextract\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)\b/i', 'Request data is turned into variables', 'A visitor can overwrite variables used later in the code.'],
        'WEAK-INDIRECT-CALL' => ['/\$\{[^}]{1,80}\}\s*\(|\$GLOBALS\s*\[[^\]]{1,80}\]\s*\(|\$\$\w+\s*\(/', 'A function is called through an indirect name', 'This makes it hard to see what the code runs.'],
        'WEAK-CRAWLER-CHECK' => ['/HTTP_USER_AGENT.{0,600}?(?:googlebot|bingbot|yandexbot|baiduspider)/is', 'Code checks for search engine crawlers', 'Caching and statistics code does this. SEO spam does it to show other content.'],
        'WEAK-DROP-HOST' => [self::DROP_HOSTS, 'Code mentions a host often used to deliver payloads or receive stolen data', 'Developers use these services too. Check what is sent or downloaded.'],
        'WEAK-IP-URL' => [self::IP_URL, 'URL uses a bare IP address', 'Legitimate services rarely do this.'],
    ];

    const JS = [
        'WEAK-JS-EVAL' => ['/(?<![\w$.])eval\s*\((?!\s*\))|\bnew\s+Function\s*\(/', 'JavaScript builds and runs code', 'Template libraries do this, and so do injected scripts.'],
        'WEAK-JS-ESCAPED' => ['/(?:\\\\x[0-9a-f]{2}){20,}|(?:%[0-9a-f]{2}){40,}/i', 'Long escaped text in JavaScript', 'Escaping hides readable text.'],
        'WEAK-JS-SCRIPT-INSERT' => ['/createElement\s*\(\s*[\'"]script[\'"]\s*\).{0,400}?\.src\s*=\s*[\'"](?:https?:)?\/\//is', 'JavaScript loads a script from another host', 'Analytics and widgets do this. Check that you know the host.'],
        'WEAK-JS-DROP-HOST' => [self::DROP_HOSTS, 'JavaScript mentions a host often used to deliver payloads or receive stolen data', 'Check what is sent or downloaded.'],
        'WEAK-JS-IP-URL' => [self::IP_URL, 'URL uses a bare IP address', 'Legitimate services rarely do this.'],
    ];

    public function php(string $code): array
    {
        $plain = '';
        foreach (Util::tokens($code) as $token) {
            // Comments become blank lines, so documentation never matches and line numbers stay right.
            $plain .= !is_array($token) ? $token
                : (in_array($token[0], [T_COMMENT, T_DOC_COMMENT], true) ? str_repeat("\n", substr_count($token[1], "\n")) : $token[1]);
        }
        return $this->match(self::PHP, $plain);
    }

    public function js(string $code): array
    {
        return $this->match(self::JS, $code);
    }

    private function match(array $rules, string $code): array
    {
        $hits = [];
        foreach ($rules as $rule => [$pattern, $title, $why]) {
            if (preg_match($pattern, $code, $m, PREG_OFFSET_CAPTURE)) {
                $offset = $m[0][1];
                $hits[] = ['rule' => $rule, 'severity' => 'low', 'line' => substr_count($code, "\n", 0, $offset) + 1, 'title' => $title, 'why' => $why,
                    'evidence' => substr($code, max(0, $offset - 20), 140), 'category' => 'weak-signal'];
            }
        }
        if (count($hits) >= self::COMBINED) {
            $hits[] = ['rule' => 'WEAK-COMBINED', 'severity' => 'medium', 'line' => null, 'title' => 'Several weak signals in one file', 'why' => 'Each one is common, but together they deserve a look.',
                'evidence' => implode(', ', array_column($hits, 'rule')), 'category' => 'weak-signal'];
        }
        return $hits;
    }
}
