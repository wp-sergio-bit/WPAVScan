<?php

namespace WPTriage;

/**
 * Static, token-based analysis. Scanned code is never executed.
 *
 * Scores what code does (attacker input reaching execution) instead of which functions it mentions.
 * Taint tracking is per function scope and does not follow calls between functions or files.
 */
final class BehaviorAnalyzer
{
    const SOURCES = ['$_GET' => 1, '$_POST' => 1, '$_REQUEST' => 1, '$_COOKIE' => 1, '$_FILES' => 1];
    const DECODERS = ['base64_decode' => 1, 'gzinflate' => 1, 'gzuncompress' => 1, 'gzdecode' => 1, 'str_rot13' => 1, 'strrev' => 1, 'hex2bin' => 1, 'convert_uudecode' => 1, 'rawurldecode' => 1];
    const REMOTE = ['curl_exec' => 1, 'wp_remote_get' => 1, 'wp_remote_post' => 1, 'wp_remote_request' => 1, 'wp_safe_remote_get' => 1, 'wp_safe_remote_post' => 1, 'wp_remote_retrieve_body' => 1, 'stream_socket_client' => 1, 'fsockopen' => 1];
    const SANITIZERS = ['intval' => 1, 'absint' => 1, 'floatval' => 1, 'boolval' => 1, 'escapeshellarg' => 1, 'md5' => 1, 'sha1' => 1, 'hash' => 1, 'crc32' => 1, 'strlen' => 1, 'count' => 1, 'is_numeric' => 1, 'is_array' => 1, 'is_string' => 1];
    const PASSTHROUGH = ['trim' => 1, 'ltrim' => 1, 'rtrim' => 1, 'stripslashes' => 1, 'wp_unslash' => 1, 'urldecode' => 1, 'strtolower' => 1, 'strtoupper' => 1, 'sprintf' => 1, 'implode' => 1, 'join' => 1, 'substr' => 1, 'str_replace' => 1, 'array_values' => 1, 'current' => 1, 'reset' => 1, 'end' => 1];
    const COMMANDS = ['system' => 1, 'exec' => 1, 'shell_exec' => 1, 'passthru' => 1, 'popen' => 1, 'proc_open' => 1, 'pcntl_exec' => 1];
    const CALLBACKS = ['call_user_func' => 0, 'call_user_func_array' => 0, 'array_map' => 0, 'array_filter' => 1, 'array_walk' => 1, 'usort' => 1, 'uasort' => 1, 'uksort' => 1, 'preg_replace_callback' => 1, 'register_shutdown_function' => 0, 'register_tick_function' => 0];
    const DANGEROUS = ['system' => 1, 'exec' => 1, 'shell_exec' => 1, 'passthru' => 1, 'popen' => 1, 'proc_open' => 1, 'pcntl_exec' => 1, 'assert' => 1, 'create_function' => 1];

    private $t = [];
    private $n = 0;
    private $lines = [];
    private $hits = [];

    /** @return array<int,array{rule:string,severity:string,line:int,title:string,why:string,evidence:string}> */
    public function analyze(string $code): array
    {
        if (strpos($code, '<?') === false) {
            $code = "<?php\n" . $code;
        }
        $this->lines = preg_split('/\R/', $code);
        $this->hits = [];
        $this->tokenize($code);

        $taint = [];
        $strings = [];
        $names = [];
        $literals = [];
        $hasDecoder = false;
        $userHideLine = null;
        $helpers = $this->requestHelpers();
        $scope = self::freshScope();

        for ($i = 0; $i < $this->n; $i++) {
            [$id, $text, $line] = $this->t[$i];

            if ($id === T_CONSTANT_ENCAPSED_STRING) {
                $value = $this->unquote($text);
                $literals[] = [$value, $line];
                if (strtolower($value) === 'administrator') {
                    $scope['adminLiteral'] = true;
                }
            }
            if (($id === T_ECHO || $id === T_PRINT) && isset($this->classify($i + 1, $this->statementEnd($i + 1), $taint)['remote'])) {
                $scope['remoteEcho'] = true;
            }
            if ($id === T_FUNCTION) {
                $next = $this->t[$i + 1] ?? null;
                if ($next !== null && $next[1] === '&') {
                    $next = $this->t[$i + 2] ?? null;
                }
                if ($next !== null && $next[0] === T_STRING) {
                    $this->flushScope($scope);
                    $scope = self::freshScope();
                    $taint = [];
                    $strings = [];
                }
            }
            if ($id === T_FOREACH && $this->text($i + 1) === '(') {
                $close = $this->closeOf($i + 1);
                for ($as = $i + 2; $as < $close; $as++) {
                    if ($this->t[$as][0] === T_AS) {
                        $flow = $this->classify($i + 2, $as - 1, $taint);
                        if ($flow !== []) {
                            for ($v = $as + 1; $v < $close; $v++) {
                                if ($this->t[$v][0] === T_VARIABLE) {
                                    $taint[$this->t[$v][1]] = $flow;
                                }
                            }
                        }
                        break;
                    }
                }
            }

            if ($id === T_VARIABLE) {
                if (isset(self::SOURCES[$text])) {
                    $scope['source'] = true;
                }
                $next = $this->text($i + 1);
                $prev = $this->t[$i - 1][0] ?? 0;
                $member = $this->isMemberToken($prev);
                if (($next === '=' || $next === '.=') && !$member) {
                    $end = $this->statementEnd($i + 2);
                    $flow = $this->classify($i + 2, $end, $taint);
                    if ($next === '.=') {
                        $taint[$text] = array_merge($taint[$text] ?? [], $flow);
                        unset($strings[$text]);
                    } else {
                        if ($flow === []) {
                            unset($taint[$text]);
                        } else {
                            $taint[$text] = $flow;
                        }
                        $fold = $this->fold($i + 2, $end);
                        if ($fold === null) {
                            unset($strings[$text]);
                        } else {
                            $strings[$text] = $fold;
                        }
                    }
                }
                $this->dynamicCall($i, $taint, $strings, $member || $prev === T_NEW);
            }

            if ($id === T_EVAL && $this->text($i + 1) === '(') {
                $this->evalSink($i, $taint);
            } elseif (in_array($id, [T_INCLUDE, T_INCLUDE_ONCE, T_REQUIRE, T_REQUIRE_ONCE], true)) {
                $flow = $this->classify($i + 1, $this->statementEnd($i + 1), $taint);
                if (isset($flow['decoded']) || isset($flow['remote'])) {
                    $this->hit('BEH-INCLUDE-PAYLOAD', 'critical', $line, 'Decoded or remote data is included as code', 'Include paths built from decoded or downloaded data can load a hidden payload.');
                } elseif (isset($flow['request'])) {
                    if ($this->hasFixedBase($i + 1)) {
                        $this->hit('BEH-INCLUDE-PREFIXED', 'medium', $line, 'Request data selects a file under a fixed directory', 'Confirm the value is validated, because path traversal could escape the directory.');
                    } else {
                        $this->hit('BEH-INCLUDE-REQUEST', 'high', $line, 'Request data controls an include path', 'A visitor may be able to choose which file executes.');
                    }
                }
            } elseif ($text === '`' && $id === 0) {
                $close = $i + 1;
                while ($close < $this->n && !($this->t[$close][0] === 0 && $this->t[$close][1] === '`')) {
                    $close++;
                }
                $this->commandFlow($this->classify($i + 1, $close - 1, $taint), $line, $i + 1 < $close && $this->hasVariable($i + 1, $close - 1));
                $i = $close;
                continue;
            }

            $name = $this->name($i);
            if ($name === null || !$this->isCall($i)) {
                continue;
            }
            $names[$name] = true;
            if (isset(self::DECODERS[$name])) {
                $hasDecoder = true;
            }
            if (isset($helpers[$name])) {
                $scope['source'] = true;
            }
            $open = $i + 1;
            $close = $this->closeOf($open);
            $args = $this->splitArgs($open, $close);

            if (isset(self::COMMANDS[$name])) {
                $this->commandFlow($this->classify($open + 1, $close - 1, $taint), $line, $this->hasVariable($open + 1, $close - 1));
            } elseif ($name === 'assert' || $name === 'create_function') {
                $flow = $this->classify($open + 1, $close - 1, $taint);
                if ($flow !== []) {
                    $this->hit('BEH-CODE-EXEC', 'critical', $line, "Untrusted data reaches {$name}()", 'This function can execute a string as PHP.');
                } elseif ($name === 'create_function') {
                    $this->hit('BEH-CREATE-FUNCTION', 'medium', $line, 'create_function() compiles code at runtime', 'This function was removed in PHP 8 and is often seen in old backdoors.');
                }
            } elseif (isset(self::CALLBACKS[$name]) && isset($args[self::CALLBACKS[$name]])) {
                $this->callback($name, $args, $taint, $strings, $line, $open, $close);
            } elseif ($name === 'preg_replace' && isset($args[0]) && $args[0][0] === $args[0][1]
                && $this->t[$args[0][0]][0] === T_CONSTANT_ENCAPSED_STRING
                && preg_match('/^.(.).*\1[imsxuADSUXJ]*e[imsxuADSUXJ]*.$/s', $this->t[$args[0][0]][1])) {
                $this->hit('BEH-PREG-EVAL', 'high', $line, 'preg_replace() uses the /e execute modifier', 'The replacement is executed as PHP on older versions.');
            } elseif ($name === 'file_put_contents' && count($args) >= 2) {
                $target = $this->classify($args[0][0], $args[0][1], $taint);
                $content = $this->classify($args[1][0], $args[1][1], $taint);
                $phpTarget = false;
                for ($k = $args[0][0]; $k <= $args[0][1]; $k++) {
                    if (stripos($this->t[$k][1], '.php') !== false) {
                        $phpTarget = true;
                    }
                }
                if ($content !== [] && ($phpTarget || isset($target['request']))) {
                    $this->hit('BEH-WRITE-CODE', 'high', $line, 'Untrusted data is written to a code path', 'This pattern is used to drop or restore backdoors.');
                }
            } elseif ($name === 'move_uploaded_file' && isset($args[1])) {
                if (isset($this->classify($args[1][0], $args[1][1], $taint)['request'])) {
                    $this->hit('BEH-UPLOAD-PATH', 'high', $line, 'Request data controls an upload destination', 'A visitor may be able to place a file at any path, including PHP.');
                }
            } elseif (($name === 'add_filter' || $name === 'add_action') && isset($args[0])) {
                $hook = strtolower($this->unquote($this->t[$args[0][0]][1]));
                if ($hook === 'all_plugins') {
                    if (isset($args[1]) && $this->callbackUnsets($args[1][0], $args[1][1])) {
                        $this->hit('BEH-HIDE-PLUGIN', 'high', $line, 'Code removes plugins from the admin list', 'Malware uses the all_plugins filter to hide itself from wp-admin.');
                    } else {
                        $this->hit('BEH-PLUGIN-LIST-FILTER', 'low', $line, 'Code filters the admin plugin list', 'Usually harmless, but confirm that it does not hide plugins.');
                    }
                } elseif ($hook === 'pre_user_query' || $hook === 'views_users') {
                    $userHideLine = $line;
                }
            } elseif ($name === 'header' && isset($args[0])) {
                $value = $this->t[$args[0][0]][1];
                if (preg_match('#content-type:\s*(application|text)/(x-)?javascript#i', $value)) {
                    $scope['jsHeader'] = $scope['jsHeader'] ?? $line;
                }
            }
            if (($name === 'wp_create_user' || $name === 'wp_insert_user') && $scope['adminLine'] === null) {
                $scope['adminLine'] = $line;
            }
        }

        $this->flushScope($scope);
        $this->fileLevel($literals, $hasDecoder, $userHideLine);
        return array_values($this->hits);
    }

    private static function freshScope(): array
    {
        return ['source' => false, 'adminLine' => null, 'adminLiteral' => false, 'jsHeader' => null, 'remoteEcho' => false];
    }

    /** Checks signals that only count when they occur together in one function. */
    private function flushScope(array $scope): void
    {
        if ($scope['jsHeader'] !== null && $scope['remoteEcho']) {
            $this->hit('BEH-JS-PROXY', 'high', $scope['jsHeader'], 'PHP serves remote content as JavaScript', 'This can inject third-party scripts while the local file looks clean.');
        }
        if ($scope['adminLine'] !== null && $scope['adminLiteral'] && $scope['source']) {
            $this->hit('BEH-CREATE-ADMIN', 'high', $scope['adminLine'], 'Request-driven code can create an administrator', 'Backdoors use this to restore access after cleanup.');
        }
    }

    /** Finds functions in this file that read request data, such as a cookie wrapper. */
    private function requestHelpers(): array
    {
        $helpers = [];
        $current = null;
        for ($k = 0; $k < $this->n; $k++) {
            if ($this->t[$k][0] === T_FUNCTION) {
                $next = $this->t[$k + 1] ?? null;
                if ($next !== null && $next[1] === '&') {
                    $next = $this->t[$k + 2] ?? null;
                }
                if ($next !== null && $next[0] === T_STRING) {
                    $current = strtolower($next[1]);
                }
            } elseif ($current !== null && $this->t[$k][0] === T_VARIABLE && isset(self::SOURCES[$this->t[$k][1]])) {
                $helpers[$current] = true;
            }
        }
        return $helpers;
    }

    /** True when an include path starts from a constant or __DIR__ rather than from the variable. */
    private function hasFixedBase(int $start): bool
    {
        while ($this->text($start) === '(') {
            $start++;
        }
        $id = $this->t[$start][0] ?? 0;
        if ($id === T_DIR || $id === T_FILE) {
            return true;
        }
        if ($id === T_STRING) {
            return $this->text($start + 1) === '.' || strtolower((string) $this->text($start)) === 'dirname';
        }
        return false;
    }

    private function callbackUnsets(int $start, int $end): bool
    {
        for ($k = $start; $k <= $end; $k++) {
            if ($this->t[$k][0] === T_UNSET) {
                return true;
            }
        }
        if ($start !== $end || $this->t[$start][0] !== T_CONSTANT_ENCAPSED_STRING) {
            return false;
        }
        $target = strtolower($this->unquote($this->t[$start][1]));
        for ($k = 0; $k < $this->n; $k++) {
            if ($this->t[$k][0] !== T_FUNCTION || strtolower((string) $this->text($k + 1)) !== $target) {
                continue;
            }
            $open = $k + 2;
            while ($open < $this->n && $this->text($open) !== '{') {
                $open++;
            }
            $depth = 0;
            for ($b = $open; $b < $this->n; $b++) {
                $text = $this->t[$b][0] === 0 ? $this->t[$b][1] : null;
                if ($text === '{' || $this->t[$b][0] === T_CURLY_OPEN || $this->t[$b][0] === T_DOLLAR_OPEN_CURLY_BRACES) {
                    $depth++;
                } elseif ($text === '}' && --$depth === 0) {
                    break;
                } elseif ($this->t[$b][0] === T_UNSET) {
                    return true;
                }
            }
        }
        return false;
    }

    /** A callback is attacker-selected only when it is a plain variable or array element. */
    private function isPlainVariable(int $start, int $end): bool
    {
        if ($this->t[$start][0] !== T_VARIABLE) {
            return false;
        }
        $k = $start + 1;
        while ($k <= $end && $this->text($k) === '[') {
            $k = $this->closeOf($k) + 1;
        }
        return $k === $end + 1;
    }

    private function fileLevel(array $literals, bool $hasDecoder, ?int $userHideLine): void
    {
        if ($userHideLine !== null) {
            $this->hit('BEH-HIDE-USER', 'medium', $userHideLine, 'Code alters the admin user list', 'This filter can hide accounts. Check the users table directly.');
        }
        if ($hasDecoder) {
            foreach ($literals as [$value, $line]) {
                if (strlen($value) >= 2048 && preg_match('/^[A-Za-z0-9+\/=\s\\\\x]+$/', $value)) {
                    $this->hit('BEH-ENCODED-BLOB', 'medium', $line, 'Large encoded string in a file that decodes data', 'Encoded blobs are commonly used to hide payloads.');
                    break;
                }
            }
        }
    }

    private function evalSink(int $i, array $taint): void
    {
        $line = $this->t[$i][2];
        $flow = $this->classify($i + 2, $this->closeOf($i + 1) - 1, $taint);
        if (isset($flow['request'])) {
            $this->hit('BEH-CODE-EXEC', 'critical', $line, 'Request data reaches eval()', 'A visitor can run arbitrary PHP. This is the core of a webshell.');
        } elseif (isset($flow['decoded']) || isset($flow['remote'])) {
            $this->hit('BEH-EVAL-PAYLOAD', 'critical', $line, 'Decoded or remote data reaches eval()', 'Hidden code is unpacked and executed at runtime.');
        } else {
            $this->hit('BEH-EVAL', 'medium', $line, 'eval() used', 'No untrusted input was traced to it, but it needs review in unverified code.');
        }
    }

    private function commandFlow(array $flow, int $line, bool $dynamic): void
    {
        if (isset($flow['request']) || isset($flow['decoded']) || isset($flow['remote'])) {
            $this->hit('BEH-COMMAND', 'critical', $line, 'Untrusted data reaches a system command', 'This can give an attacker command execution on the server.');
        } elseif ($dynamic) {
            $this->hit('BEH-COMMAND-DYNAMIC', 'low', $line, 'System command built from a variable', 'No untrusted input was traced to it. Review the command.');
        }
    }

    private function dynamicCall(int $i, array $taint, array $strings, bool $skip): void
    {
        if ($skip) {
            return;
        }
        $text = $this->t[$i][1];
        $j = $i + 1;
        while ($this->text($j) === '[') {
            $j = $this->closeOf($j) + 1;
        }
        if ($this->text($j) !== '(') {
            return;
        }
        $line = $this->t[$i][2];
        $callee = isset(self::SOURCES[$text]) ? ['request' => true] : ($taint[$text] ?? []);
        $argFlow = $this->classify($j + 1, $this->closeOf($j) - 1, $taint);
        if (isset($callee['request'])) {
            $this->hit('BEH-DYNAMIC-CALL', 'critical', $line, 'Request data chooses which function runs', 'A visitor can call any PHP function.');
        } elseif (isset($strings[$text]) && isset(self::DANGEROUS[strtolower($strings[$text])])) {
            $this->hit('BEH-DYNAMIC-CALL', $argFlow === [] ? 'high' : 'critical', $line, 'Obfuscated call to ' . strtolower($strings[$text]) . '()', 'The function name is hidden in a variable.');
        } elseif (isset($callee['decoded'])) {
            $this->hit('BEH-DYNAMIC-CALL', 'high', $line, 'Decoded data chooses which function runs', 'Function names decoded at runtime are a common obfuscation.');
        }
    }

    private function callback(string $name, array $args, array $taint, array $strings, int $line, int $open, int $close): void
    {
        [$s, $e] = $args[self::CALLBACKS[$name]];
        $flow = $this->classify($s, $e, $taint);
        $target = null;
        if ($s === $e && $this->t[$s][0] === T_VARIABLE) {
            $target = $strings[$this->t[$s][1]] ?? null;
        } else {
            $target = $this->fold($s, $e);
        }
        if (isset($flow['direct']) && $this->isPlainVariable($s, $e)) {
            $this->hit('BEH-CALLBACK', 'critical', $line, "Request data chooses the {$name}() callback", 'A visitor can call any PHP function.');
        } elseif ($target !== null && isset(self::DANGEROUS[strtolower($target)])) {
            $all = $this->classify($open + 1, $close - 1, $taint);
            $this->hit('BEH-CALLBACK', $all === [] ? 'high' : 'critical', $line, "{$name}() calls " . strtolower($target) . '()', 'Execution is hidden behind a callback.');
        }
    }

    private function classify(int $start, int $end, array $taint): array
    {
        $out = [];
        // Input passed through an unknown function is still tracked, but is no longer "direct".
        $unknownUntil = -1;
        for ($k = $start; $k <= $end && $k < $this->n; $k++) {
            [$id, $text] = $this->t[$k];
            if ($id === T_VARIABLE) {
                if (isset(self::SOURCES[$text])) {
                    $out['request'] = true;
                    if ($k > $unknownUntil) {
                        $out['direct'] = true;
                    }
                } elseif ($text === '$_SERVER') {
                    if ($this->text($k + 1) === '[' && ($this->t[$k + 2][0] ?? 0) === T_CONSTANT_ENCAPSED_STRING
                        && preg_match('/^.(HTTP_|QUERY_STRING|REQUEST_URI|PHP_SELF|PATH_INFO)/', $this->t[$k + 2][1])) {
                        $out['request'] = true;
                    }
                } elseif (isset($taint[$text])) {
                    $inherited = $taint[$text];
                    if ($k <= $unknownUntil) {
                        unset($inherited['direct']);
                    }
                    $out += $inherited;
                }
                // An index only selects from an existing array, so it does not taint the value.
                while ($this->text($k + 1) === '[') {
                    $k = $this->closeOf($k + 1);
                }
            } elseif ($id === T_CONSTANT_ENCAPSED_STRING) {
                if (stripos($text, 'php://input') !== false) {
                    $out['request'] = true;
                }
            } elseif (($id === T_ISSET || $id === T_EMPTY) && $this->text($k + 1) === '(') {
                $k = $this->closeOf($k + 1);
            } else {
                $name = $this->name($k);
                if ($name !== null && $this->isCall($k)) {
                    if (isset(self::SANITIZERS[$name])) {
                        $k = $this->closeOf($k + 1);
                    } elseif (isset(self::DECODERS[$name])) {
                        $out['decoded'] = true;
                    } elseif (isset(self::REMOTE[$name]) || $this->isRemoteRead($name, $k)) {
                        $out['remote'] = true;
                    } elseif ($name === 'getallheaders') {
                        $out['request'] = true;
                    } elseif (!isset(self::PASSTHROUGH[$name])) {
                        $unknownUntil = max($unknownUntil, $this->closeOf($k + 1));
                    }
                }
            }
        }
        return $out;
    }

    private function isRemoteRead(string $name, int $i): bool
    {
        if (!in_array($name, ['file_get_contents', 'fopen', 'file', 'readfile'], true)) {
            return false;
        }
        $close = $this->closeOf($i + 1);
        for ($k = $i + 2; $k < $close; $k++) {
            if ($this->t[$k][0] === T_CONSTANT_ENCAPSED_STRING && preg_match('#^.(https?|ftp)://#i', $this->t[$k][1])) {
                return true;
            }
        }
        return false;
    }

    /** Evaluates string concatenation and pure decoders on literals, without running scanned code. */
    private function fold(int $start, int $end): ?string
    {
        if ($start > $end) {
            return null;
        }
        $name = $this->name($start);
        if ($name !== null && $this->text($start + 1) === '(' && $this->closeOf($start + 1) === $end) {
            $inner = $this->fold($start + 2, $end - 1);
            if ($inner === null) {
                return null;
            }
            switch ($name) {
                case 'strrev':
                    return strrev($inner);
                case 'str_rot13':
                    return str_rot13($inner);
                case 'base64_decode':
                    $decoded = base64_decode($inner, true);
                    return $decoded === false ? null : $decoded;
                case 'hex2bin':
                    $decoded = ctype_xdigit($inner) && strlen($inner) % 2 === 0 ? hex2bin($inner) : false;
                    return $decoded === false ? null : $decoded;
                case 'strtolower':
                    return strtolower($inner);
            }
            return null;
        }
        $out = '';
        for ($k = $start; $k <= $end; $k++) {
            $expectString = ($k - $start) % 2 === 0;
            if ($expectString && $this->t[$k][0] === T_CONSTANT_ENCAPSED_STRING) {
                $out .= $this->unquote($this->t[$k][1]);
            } elseif (!$expectString && $this->t[$k][1] === '.') {
                continue;
            } else {
                return null;
            }
        }
        return ($end - $start) % 2 === 0 ? $out : null;
    }

    private function tokenize(string $code): void
    {
        $this->t = [];
        $line = 1;
        foreach (@token_get_all($code) as $token) {
            if (is_array($token)) {
                $line = $token[2];
                if (!in_array($token[0], [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], true)) {
                    $this->t[] = [$token[0], $token[1], $line];
                }
                $line += substr_count($token[1], "\n");
            } else {
                $this->t[] = [0, $token, $line];
            }
        }
        $this->n = count($this->t);
    }

    private function text(int $i): ?string
    {
        return $this->t[$i][1] ?? null;
    }

    private function name(int $i): ?string
    {
        if (!isset($this->t[$i])) {
            return null;
        }
        $id = $this->t[$i][0];
        if ($id === T_STRING || (defined('T_NAME_FULLY_QUALIFIED') && $id === T_NAME_FULLY_QUALIFIED)) {
            return strtolower(ltrim($this->t[$i][1], '\\'));
        }
        return null;
    }

    private function isMemberToken(int $id): bool
    {
        return $id === T_OBJECT_OPERATOR || $id === T_DOUBLE_COLON
            || (defined('T_NULLSAFE_OBJECT_OPERATOR') && $id === T_NULLSAFE_OBJECT_OPERATOR);
    }

    private function isCall(int $i): bool
    {
        if ($this->text($i + 1) !== '(') {
            return false;
        }
        $prev = $this->t[$i - 1][0] ?? 0;
        if ($this->isMemberToken($prev) || $prev === T_FUNCTION || $prev === T_NEW || $prev === T_CONST) {
            return false;
        }
        return !($this->text($i - 1) === '&' && ($this->t[$i - 2][0] ?? 0) === T_FUNCTION);
    }

    private function closeOf(int $open): int
    {
        $pair = ['(' => ')', '[' => ']'];
        $o = $this->text($open);
        if (!isset($pair[$o])) {
            return $open;
        }
        $c = $pair[$o];
        $depth = 0;
        for ($k = $open; $k < $this->n; $k++) {
            $text = $this->t[$k][0] === 0 ? $this->t[$k][1] : null;
            if ($text === $o) {
                $depth++;
            } elseif ($text === $c && --$depth === 0) {
                return $k;
            }
        }
        return $this->n - 1;
    }

    private function statementEnd(int $start): int
    {
        $depth = 0;
        for ($k = $start; $k < $this->n; $k++) {
            [$id, $text] = $this->t[$k];
            if ($id === T_CURLY_OPEN || $id === T_DOLLAR_OPEN_CURLY_BRACES) {
                $depth++;
            } elseif ($id === 0) {
                if ($text === '(' || $text === '[' || $text === '{') {
                    $depth++;
                } elseif ($text === ')' || $text === ']' || $text === '}') {
                    if (--$depth < 0) {
                        return $k - 1;
                    }
                } elseif (($text === ';' || $text === ',') && $depth === 0) {
                    return $k - 1;
                }
            } elseif ($id === T_CLOSE_TAG && $depth === 0) {
                return $k - 1;
            }
        }
        return $this->n - 1;
    }

    private function splitArgs(int $open, int $close): array
    {
        if ($close <= $open + 1) {
            return [];
        }
        $args = [];
        $start = $open + 1;
        $depth = 0;
        for ($k = $open + 1; $k < $close; $k++) {
            if ($this->t[$k][0] !== 0) {
                if ($this->t[$k][0] === T_CURLY_OPEN || $this->t[$k][0] === T_DOLLAR_OPEN_CURLY_BRACES) {
                    $depth++;
                }
                continue;
            }
            $text = $this->t[$k][1];
            if ($text === '(' || $text === '[' || $text === '{') {
                $depth++;
            } elseif ($text === ')' || $text === ']' || $text === '}') {
                $depth--;
            } elseif ($text === ',' && $depth === 0) {
                $args[] = [$start, $k - 1];
                $start = $k + 1;
            }
        }
        if ($start <= $close - 1) {
            $args[] = [$start, $close - 1];
        }
        return $args;
    }

    private function hasVariable(int $start, int $end): bool
    {
        for ($k = $start; $k <= $end && $k < $this->n; $k++) {
            if ($this->t[$k][0] === T_VARIABLE) {
                return true;
            }
        }
        return false;
    }

    private function unquote(string $literal): string
    {
        if (strlen($literal) < 2) {
            return $literal;
        }
        $inner = substr($literal, 1, -1);
        return $literal[0] === '"' ? stripcslashes($inner) : str_replace(["\\'", '\\\\'], ["'", '\\'], $inner);
    }

    private function hit(string $rule, string $severity, int $line, string $title, string $why): void
    {
        $key = $rule . ':' . $line;
        $existing = $this->hits[$key] ?? null;
        if ($existing !== null && Finding::SEVERITIES[$existing['severity']] >= Finding::SEVERITIES[$severity]) {
            return;
        }
        $this->hits[$key] = [
            'rule' => $rule,
            'severity' => $severity,
            'line' => $line,
            'title' => $title,
            'why' => $why,
            'evidence' => (string) ($this->lines[$line - 1] ?? ''),
        ];
    }
}
