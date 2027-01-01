<?php

namespace WPAVScan;

/**
 * Recognizes attacker tools by what they can do rather than by their names, which change constantly.
 * A file manager, for example, lets a visitor choose paths to list, write, rename, or delete.
 */
final class WebshellAnalyzer
{
    const SOURCES = ['$_GET' => 1, '$_POST' => 1, '$_REQUEST' => 1, '$_COOKIE' => 1, '$_FILES' => 1];
    const GUARDS = ['current_user_can' => 1, 'wp_verify_nonce' => 1, 'check_admin_referer' => 1, 'check_ajax_referer' => 1, 'is_user_logged_in' => 1, 'is_super_admin' => 1, 'wp_handle_upload' => 1, 'wp_handle_sideload' => 1, 'media_handle_upload' => 1];
    const VALIDATORS = ['wp_check_filetype' => 1, 'wp_check_filetype_and_ext' => 1, 'pathinfo' => 1, 'finfo_file' => 1, 'mime_content_type' => 1, 'getimagesize' => 1, 'exif_imagetype' => 1, 'in_array' => 1, 'preg_match' => 1];
    const LISTING = ['scandir' => 1, 'opendir' => 1, 'readdir' => 1, 'glob' => 1];
    const ACTIONS = [
        'read' => ['file_get_contents', 'readfile', 'highlight_file', 'show_source', 'file'],
        'write' => ['file_put_contents', 'fopen'],
        'delete' => ['unlink', 'rmdir'],
        'move' => ['rename', 'copy'],
        'permissions' => ['chmod', 'chown', 'chgrp', 'touch'],
        'create' => ['mkdir'],
        'execute' => ['system', 'exec', 'shell_exec', 'passthru', 'popen', 'proc_open'],
    ];
    const CHANGES = ['write', 'delete', 'move', 'permissions', 'create', 'upload'];
    const MIN_CAPABILITIES = 3;
    const MIN_CHANGES = 2;
    const MIN_SECRET_GATES = 2;
    const CODE_HOSTS = '#(?:raw\.githubusercontent\.com|gist\.githubusercontent\.com|pastebin\.com/raw|paste\.ee/r|transfer\.sh)/\S*\.(?:php\d?|phtml|txt)\b#i';
    const PAYLOAD_IN_STRING = '/\b(?:eval|assert|shell_exec|system|passthru|move_uploaded_file)\s*\(|\$_(?:POST|GET|REQUEST|FILES)\b/';
    const CREDENTIAL = '/pass|pwd|card|cvv|cvc|ssn|\botp\b|ccnum/i';

    private $t = [];
    private $n = 0;
    private $lines = [];
    private $hits = [];
    private $tainted = [];

    /** @return array<int,array<string,mixed>> */
    public function analyze(array $tokens, array $lines): array
    {
        $this->t = $tokens;
        $this->n = count($tokens);
        $this->lines = $lines;
        $this->hits = [];
        $this->tainted = [];
        $this->trackRequestVariables();

        $guarded = false;
        $validated = false;
        $listing = null;
        $capabilities = [];
        $uploads = [];
        $mailer = null;
        $writes = false;
        $readsFiles = false;
        $includes = false;
        for ($i = 0; $i < $this->n; $i++) {
            if (in_array($this->t[$i][0], [T_INCLUDE, T_INCLUDE_ONCE, T_REQUIRE, T_REQUIRE_ONCE, T_EVAL], true)) {
                $includes = true;
            }
            $name = $this->callAt($i);
            if ($name === null) {
                continue;
            }
            $writes = $writes || in_array($name, ['file_put_contents', 'fwrite', 'fputs'], true);
            $readsFiles = $readsFiles || in_array($name, ['file_get_contents', 'readfile', 'file', 'fopen', 'highlight_file', 'show_source'], true);
            $line = $this->t[$i][2];
            $close = $this->closeOf($i + 1);
            $guarded = $guarded || isset(self::GUARDS[$name]);
            $validated = $validated || isset(self::VALIDATORS[$name]);
            if (isset(self::LISTING[$name])) {
                $listing = $listing ?? $line;
            }
            if ($name === 'mail') {
                $mailer = $mailer ?? $line;
            }
            // Upload libraries move a path held in an object. Attacker tools pass $_FILES straight through.
            if (($name === 'move_uploaded_file' && $this->requestIn($i + 2, $close)) || ($name === 'copy' && $this->mentions($i + 2, $close, '$_FILES'))) {
                $uploads[] = $line;
                $capabilities['upload'] = $capabilities['upload'] ?? $line;
                continue;
            }
            if ($name === 'unlink' && $this->isOwnFile($i + 2, $close)) {
                $this->hit('BEH-SELF-DELETE', 'high', 'low', $line, 'Script deletes itself after running', 'Droppers remove themselves to destroy evidence.');
            }
            if ($name === 'touch' && $this->backdates($i + 2, $close)) {
                $this->hit('BEH-TIMESTOMP', 'high', 'low', $line, 'Script forges a file modification date', 'Attackers backdate files so they do not stand out.');
            }
            foreach (self::ACTIONS as $action => $functions) {
                if (in_array($name, $functions, true) && $this->requestIn($i + 2, $close)) {
                    $capabilities[$action] = $capabilities[$action] ?? $line;
                }
            }
        }

        $this->remotePayload($writes || $includes);
        if (!$guarded) {
            $this->embeddedPayload($writes);
            $this->configTheft($readsFiles);
            $this->secretBackdoor();
            if ($uploads !== [] && !$validated) {
                $this->hit('BEH-UPLOADER', 'high', 'medium', $uploads[0], 'Uploads files with no type check or login check', 'A visitor can use this to place a webshell on the server.');
            }
            $this->fileManager($capabilities, $listing);
            $this->credentialHarvest($mailer);
        }
        return $this->hits;
    }

    /** Downloads code from a public paste or raw-file host and stores or runs it. */
    private function remotePayload(bool $usesIt): void
    {
        if (!$usesIt) {
            return;
        }
        foreach ($this->t as [$id, $text, $line]) {
            if (($id === T_CONSTANT_ENCAPSED_STRING || $id === T_ENCAPSED_AND_WHITESPACE) && preg_match(self::CODE_HOSTS, $text)) {
                $this->hit('BEH-REMOTE-PAYLOAD', 'critical', 'high', $line, 'Code is fetched from a public paste or raw-file host', 'Droppers keep their payload on these hosts so it can be swapped at any time.');
                return;
            }
        }
    }

    /** A webshell carried inside a string and written to disk. */
    private function embeddedPayload(bool $writes): void
    {
        if (!$writes) {
            return;
        }
        foreach ($this->t as [$id, $text, $line]) {
            if ($id === T_CONSTANT_ENCAPSED_STRING && stripos($text, '<?php') !== false && preg_match(self::PAYLOAD_IN_STRING, $text)) {
                $this->hit('BEH-EMBEDDED-PAYLOAD', 'critical', 'medium', $line, 'A PHP script is embedded in a string and written to disk', 'Droppers carry a webshell this way and install it when run.');
                return;
            }
        }
    }

    /** Reads wp-config.php behind a hard-coded secret in the request. */
    private function configTheft(bool $readsFiles): void
    {
        if (!$readsFiles) {
            return;
        }
        $config = false;
        foreach ($this->t as [$id, $text]) {
            if ($id === T_CONSTANT_ENCAPSED_STRING && stripos($text, 'wp-config.php') !== false) {
                $config = true;
                break;
            }
        }
        $gate = $this->secretGates()[0];
        if ($config && $gate !== null) {
            $this->hit('BEH-CONFIG-THEFT', 'critical', 'high', $gate, 'wp-config.php is read behind a hard-coded secret', 'This gives an attacker the database password and security keys.');
        }
    }

    /** Access controlled by secrets in the code, such as a query value plus a custom header. */
    private function secretBackdoor(): void
    {
        [$line, $keys, $customHeader] = $this->secretGates();
        if ($line !== null && (count($keys) >= self::MIN_SECRET_GATES || $customHeader)) {
            $this->hit('BEH-SECRET-GATE', 'critical', 'high', $line, 'Code is unlocked by hard-coded secrets in the request', 'Backdoors use private tokens so only the attacker can trigger them.');
        }
    }

    /** @return array{0:?int,1:array<string,bool>,2:bool} first line, request keys used, and whether one is a custom header */
    private function secretGates(): array
    {
        $first = null;
        $keys = [];
        $customHeader = false;
        for ($i = 0; $i < $this->n; $i++) {
            [$id, $text, $line] = $this->t[$i];
            if ($id !== T_VARIABLE || !in_array($text, ['$_GET', '$_POST', '$_REQUEST', '$_COOKIE', '$_SERVER'], true) || $this->text($i + 1) !== '[' || $this->text($i + 3) !== ']') {
                continue;
            }
            if (!in_array($this->t[$i + 4][0] ?? 0, [T_IS_IDENTICAL, T_IS_NOT_IDENTICAL, T_IS_EQUAL, T_IS_NOT_EQUAL], true)
                || ($this->t[$i + 5][0] ?? 0) !== T_CONSTANT_ENCAPSED_STRING || !preg_match('/^.(?=[^\'"]*\d)[\w-]{6,}.$/', $this->t[$i + 5][1])) {
                continue;
            }
            $key = trim((string) $this->text($i + 2), '\'"');
            $first = $first ?? $line;
            $keys[$text . ':' . $key] = true;
            $customHeader = $customHeader || ($text === '$_SERVER' && strpos($key, 'HTTP_X_') === 0);
        }
        return [$first, $keys, $customHeader];
    }

    private function fileManager(array $capabilities, ?int $listing): void
    {
        $changes = array_intersect(self::CHANGES, array_keys($capabilities));
        $count = count($capabilities) + ($listing !== null ? 1 : 0);
        if ($count >= self::MIN_CAPABILITIES && count($changes) >= self::MIN_CHANGES) {
            $names = array_keys($capabilities);
            if ($listing !== null) {
                array_unshift($names, 'list');
            }
            $line = min(array_values($capabilities));
            $this->hit('BEH-FILE-MANAGER', 'critical', 'medium', $line, 'Web file manager controlled by request data (' . implode(', ', $names) . ')', 'Attackers use these to browse and change every file, and no login check was found.');
        }
    }

    /** Posted credentials that leave by email, Telegram, or an append-only log file. */
    private function credentialHarvest(?int $mailer): void
    {
        $fields = [];
        $sensitive = null;
        $exfil = $mailer;
        for ($i = 0; $i < $this->n; $i++) {
            [$id, $text, $line] = $this->t[$i];
            if ($id === T_CONSTANT_ENCAPSED_STRING && stripos($text, 'api.telegram.org') !== false) {
                $exfil = $exfil ?? $line;
            }
            $call = $this->callAt($i);
            if (($call === 'fopen' && $this->hasLiteral($i + 2, $this->closeOf($i + 1), '/^[\'"]a\+?b?[\'"]$/'))
                || ($call === 'file_put_contents' && $this->mentionsName($i + 2, $this->closeOf($i + 1), 'FILE_APPEND'))) {
                $exfil = $exfil ?? $line;
            }
            if (($text !== '$_POST' && $text !== '$_REQUEST') || $id !== T_VARIABLE || $this->text($i + 1) !== '[' || ($this->t[$i + 2][0] ?? 0) !== T_CONSTANT_ENCAPSED_STRING) {
                continue;
            }
            $key = trim($this->t[$i + 2][1], '\'"');
            $fields[$key] = true;
            $label = false;
            for ($k = max(0, $i - 5); $k < $i; $k++) {
                if ($this->t[$k][0] === T_CONSTANT_ENCAPSED_STRING && preg_match(self::CREDENTIAL, $this->t[$k][1])) {
                    $label = true;
                }
            }
            if ($label || preg_match(self::CREDENTIAL, $key)) {
                $sensitive = $sensitive ?? $line;
            }
        }
        if ($sensitive !== null && $exfil !== null && count($fields) >= 2) {
            $this->hit('BEH-CREDENTIAL-HARVEST', 'critical', 'medium', $sensitive, 'Posted passwords or card data are collected', 'Phishing kits store or email what victims type.');
        }
    }

    private function trackRequestVariables(): void
    {
        for ($i = 0; $i < $this->n; $i++) {
            if ($this->t[$i][0] !== T_VARIABLE || $this->text($i + 1) !== '=') {
                continue;
            }
            $end = $i + 2;
            $depth = 0;
            while ($end < $this->n) {
                $text = $this->t[$end][0] === 0 ? $this->t[$end][1] : null;
                if ($text === '(' || $text === '[') {
                    $depth++;
                } elseif ($text === ')' || $text === ']') {
                    if (--$depth < 0) {
                        break;
                    }
                } elseif ($text === ';' && $depth === 0) {
                    break;
                }
                $end++;
            }
            if ($this->requestIn($i + 2, $end)) {
                $this->tainted[$this->t[$i][1]] = true;
            }
        }
    }

    private function requestIn(int $start, int $end): bool
    {
        for ($k = $start; $k < $end && $k < $this->n; $k++) {
            if ($this->t[$k][0] === T_VARIABLE && (isset(self::SOURCES[$this->t[$k][1]]) || isset($this->tainted[$this->t[$k][1]]))) {
                return true;
            }
        }
        return false;
    }

    private function mentions(int $start, int $end, string $variable): bool
    {
        for ($k = $start; $k < $end && $k < $this->n; $k++) {
            if ($this->t[$k][0] === T_VARIABLE && $this->t[$k][1] === $variable) {
                return true;
            }
        }
        return false;
    }

    private function mentionsName(int $start, int $end, string $name): bool
    {
        for ($k = $start; $k < $end && $k < $this->n; $k++) {
            if ($this->t[$k][0] === T_STRING && $this->t[$k][1] === $name) {
                return true;
            }
        }
        return false;
    }

    private function hasLiteral(int $start, int $end, string $pattern): bool
    {
        for ($k = $start; $k < $end && $k < $this->n; $k++) {
            if ($this->t[$k][0] === T_CONSTANT_ENCAPSED_STRING && preg_match($pattern, $this->t[$k][1])) {
                return true;
            }
        }
        return false;
    }

    private function isOwnFile(int $start, int $end): bool
    {
        if ($end === $start + 1 && $this->t[$start][0] === T_FILE) {
            return true;
        }
        return $this->t[$start][1] === '$_SERVER' && preg_match('/SCRIPT_FILENAME/', (string) $this->text($start + 2)) === 1;
    }

    /** touch($file, time() - N) or touch($file, filemtime($other)). */
    private function backdates(int $start, int $end): bool
    {
        $depth = 0;
        for ($k = $start; $k < $end; $k++) {
            $text = $this->t[$k][0] === 0 ? $this->t[$k][1] : null;
            if ($text === '(' || $text === '[') {
                $depth++;
            } elseif ($text === ')' || $text === ']') {
                $depth--;
            } elseif ($text === ',' && $depth === 0) {
                $second = strtolower(implode('', array_map(function ($token) {
                    return $token[1];
                }, array_slice($this->t, $k + 1, min(40, $end - $k - 1)))));
                return strpos($second, 'filemtime(') !== false || (strpos($second, 'time()') !== false && strpos($second, '-') !== false);
            }
        }
        return false;
    }

    private function callAt(int $i): ?string
    {
        $id = $this->t[$i][0];
        if (($id !== T_STRING && !(defined('T_NAME_FULLY_QUALIFIED') && $id === T_NAME_FULLY_QUALIFIED)) || $this->text($i + 1) !== '(') {
            return null;
        }
        $prev = $this->t[$i - 1][0] ?? 0;
        if ($prev === T_OBJECT_OPERATOR || $prev === T_DOUBLE_COLON || $prev === T_FUNCTION || $prev === T_NEW
            || (defined('T_NULLSAFE_OBJECT_OPERATOR') && $prev === T_NULLSAFE_OBJECT_OPERATOR)) {
            return null;
        }
        return strtolower(ltrim($this->t[$i][1], '\\'));
    }

    private function closeOf(int $open): int
    {
        $depth = 0;
        for ($k = $open; $k < $this->n; $k++) {
            if ($this->t[$k][0] !== 0) {
                continue;
            }
            if ($this->t[$k][1] === '(') {
                $depth++;
            } elseif ($this->t[$k][1] === ')' && --$depth === 0) {
                return $k;
            }
        }
        return $this->n - 1;
    }

    private function text(int $i): ?string
    {
        return $this->t[$i][1] ?? null;
    }

    private function hit(string $rule, string $severity, string $component, int $line, string $title, string $why): void
    {
        $this->hits[] = [
            'rule' => $rule,
            'severity' => $severity,
            'component_severity' => $component,
            'line' => $line,
            'title' => $title,
            'why' => $why,
            'evidence' => (string) ($this->lines[$line - 1] ?? ''),
        ];
    }
}
