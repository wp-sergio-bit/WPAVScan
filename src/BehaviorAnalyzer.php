<?php

namespace WPAVScan;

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
    const HARMLESS_CODECS = ['gzinflate' => 1, 'gzdeflate' => 1, 'gzencode' => 1, 'gzdecode' => 1, 'gzcompress' => 1, 'gzuncompress' => 1, 'base64_encode' => 1, 'base64_decode' => 1];
    const DANGEROUS = ['system' => 1, 'exec' => 1, 'shell_exec' => 1, 'passthru' => 1, 'popen' => 1, 'proc_open' => 1, 'pcntl_exec' => 1, 'assert' => 1, 'create_function' => 1];

    const AUTH_CHECKS = ['wp_authenticate' => 1, 'wp_signon' => 1, 'wp_check_password' => 1, 'password_verify' => 1, 'hash_equals' => 1, 'wp_verify_nonce' => 1, 'check_ajax_referer' => 1, 'check_admin_referer' => 1, 'current_user_can' => 1];
    const OPEN_ROUTE_SINKS = ['wp_insert_user' => 1, 'wp_create_user' => 1, 'wp_update_user' => 1, 'wp_set_auth_cookie' => 1, 'add_role' => 1, 'activate_plugin' => 1, 'activate_plugins' => 1, 'file_put_contents' => 1, 'move_uploaded_file' => 1, 'unserialize' => 1, 'system' => 1, 'exec' => 1, 'shell_exec' => 1, 'passthru' => 1, 'popen' => 1, 'proc_open' => 1, 'assert' => 1];
    const EXFIL = ['wp_remote_post' => 1, 'wp_remote_get' => 1, 'wp_remote_request' => 1, 'wp_safe_remote_post' => 1, 'curl_setopt' => 1, 'curl_setopt_array' => 1, 'mail' => 1, 'wp_mail' => 1, 'file_put_contents' => 1, 'fwrite' => 1, 'fputs' => 1, 'error_log' => 1];
    const SYSTEM_WRITERS = ['file_put_contents' => 1, 'fopen' => 1, 'copy' => 1, 'rename' => 1, 'symlink' => 1];
    const CRAWLERS = '/googlebot|bingbot|yandexbot|baiduspider|slurp|duckduckbot|facebookexternalhit|^(?:google|bing|yandex|baidu)$/i';
    const LOADER_WRAPPERS = '#(?:phar|zip|data|expect|compress\.zlib|compress\.bzip2)://|php://(?:filter|input)#i';
    const MEDIA_PATH = '/\.(?:jpe?g|png|gif|webp|ico|bmp|svg|pdf|zip|mp3|mp4|txt|log|dat|bin)$/i';
    /** Limits for resolving hidden names, so a hostile file cannot use up memory. */
    const MAX_FOLD_BYTES = 65536;
    const MAX_FOLD_TOTAL = 4194304;
    const MAX_FOLD_DEPTH = 32;
    const SYSTEM_PERSISTENCE = '#authorized_keys|/etc/cron|\.bashrc|\.bash_profile#i';

    private $t = [];
    private $n = 0;
    private $lines = [];
    private $hits = [];
    private $liveStrings = [];
    private $folded = 0;
    private $functions = null;
    private $ownName = null;
    private $menuAdded = [];
    private $menuRemoved = [];

    /**
     * @param string|null $path where the file is, which lets a script be recognized when it overwrites itself
     * @return array<int,array{rule:string,severity:string,line:int,title:string,why:string,evidence:string}>
     */
    public function analyze(string $code, ?string $path = null): array
    {
        $this->ownName = $path === null ? null : strtolower(basename($path));
        $this->menuAdded = [];
        $this->menuRemoved = [];
        if (strpos($code, '<?') === false) {
            $code = "<?php\n" . $code;
        }
        $this->lines = preg_split('/\R/', $code);
        $this->hits = [];
        $this->liveStrings = [];
        $this->folded = 0;
        $this->functions = null;
        $this->tokenize($code);

        $taint = [];
        $strings = [];
        $names = [];
        $userHideLine = null;
        $helpers = $this->requestHelpers();
        $scope = self::freshScope();

        for ($i = 0; $i < $this->n; $i++) {
            [$id, $text, $line] = $this->t[$i];

            if ($id === T_CONSTANT_ENCAPSED_STRING) {
                $value = $this->unquote($text);
                if (strtolower($value) === 'administrator') {
                    $scope['adminLiteral'] = true;
                }
                if (preg_match(self::CRAWLERS, $value)) {
                    $scope['crawler'] = true;
                }
            }
            if (($id === T_ECHO || $id === T_PRINT) && isset($this->classify($i + 1, $this->statementEnd($i + 1), $taint)['remote'])) {
                $scope['remoteEcho'] = true;
                $this->noteCloakAction($scope, $line);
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
                    $this->liveStrings = [];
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
                // The key may be unquoted, as in $_SERVER[HTTP_USER_AGENT].
                if ($text === '$_SERVER' && $this->text($i + 1) === '[' && $this->unquote((string) $this->text($i + 2)) === 'HTTP_USER_AGENT'
                    || ($text === '$_SERVER' && $this->text($i + 1) === '[' && $this->text($i + 2) === 'HTTP_USER_AGENT')) {
                    $scope['userAgent'] = true;
                }
                $next = $this->text($i + 1);
                $prev = $this->t[$i - 1][0] ?? 0;
                $member = $this->isMemberToken($prev);
                if (($next === '=' || $next === '.=') && !$member) {
                    $end = $this->statementEnd($i + 2);
                    // A closure that reads the request is not itself request data, so calling it is safe.
                    $isClosure = in_array($this->t[$i + 2][0] ?? 0, [T_FUNCTION, T_FN, T_STATIC], true);
                    $flow = $isClosure ? [] : $this->classify($i + 2, $end, $taint);
                    if ($next === '=') {
                        if ($this->keepsFixedBase($i + 2, $end, $scope['fixedPaths'])) {
                            $scope['fixedPaths'][$text] = true;
                        } else {
                            unset($scope['fixedPaths'][$text]);
                        }
                    }
                    if ($next === '=') {
                        unset($scope['selfVars'][$text], $scope['handles'][$text]);
                        $target = $this->writeTarget($i + 2, $end, $scope['selfVars']);
                        if ($target === 'self') {
                            $scope['selfVars'][$text] = true;
                        }
                        $open = $this->text($i + 2) === '@' ? $i + 3 : $i + 2;
                        if ($this->name($open) === 'fopen' && $this->isCall($open)) {
                            $openArgs = $this->splitArgs($open + 1, $this->closeOf($open + 1));
                            if (isset($openArgs[1]) && preg_match('/[waxc+]/', $this->literalText($openArgs[1][0], $openArgs[1][1]))) {
                                $scope['handles'][$text] = $this->writeTarget($openArgs[0][0], $openArgs[0][1], $scope['selfVars']);
                            }
                        }
                    }
                    if ($this->readsPassword($i + 2, $end, $scope['pwdVars'])) {
                        $scope['pwdVars'][$text] = true;
                    }
                    if ($next === '.=') {
                        $taint[$text] = array_merge($taint[$text] ?? [], $flow);
                        $fold = isset($strings[$text]) ? $this->fold($i + 2, $end) : null;
                        if ($fold === null || !$this->foldFits(strlen($strings[$text]) + strlen($fold))) {
                            unset($strings[$text]);
                        } else {
                            $strings[$text] .= $fold;
                        }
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
                    $this->liveStrings = $strings;
                }
                $this->dynamicCall($i, $taint, $strings, $member || $prev === T_NEW);
            }

            if ($id === T_EVAL && $this->text($i + 1) === '(') {
                $this->evalSink($i, $taint);
            } elseif (in_array($id, [T_INCLUDE, T_INCLUDE_ONCE, T_REQUIRE, T_REQUIRE_ONCE], true)) {
                $includeEnd = $this->statementEnd($i + 1);
                $flow = $this->classify($i + 1, $includeEnd, $taint);
                $this->noteCloakAction($scope, $line);
                $this->loaderPath($i + 1, $includeEnd, $line);
                if (isset($flow['decoded']) || isset($flow['remote'])) {
                    $this->hit('BEH-INCLUDE-PAYLOAD', 'critical', $line, 'Decoded or remote data is included as code', 'Include paths built from decoded or downloaded data can load a hidden payload.');
                } elseif (isset($flow['request'])) {
                    if ($this->hasFixedBase($i + 1) || $this->isFixedVariable($i + 1, $scope['fixedPaths'])) {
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
            if (isset($helpers[$name])) {
                $scope['source'] = true;
            }
            $open = $i + 1;
            $close = $this->closeOf($open);
            $args = $this->splitArgs($open, $close);
            $this->backdoorCall($name, $args, $open, $close, $line, $taint, $scope);

            if (isset(self::COMMANDS[$name])) {
                // Only the first argument is the command. exec() fills later ones with its output.
                if (isset($args[0])) {
                    $this->commandFlow($this->classify($args[0][0], $args[0][1], $taint), $line, $this->hasVariable($args[0][0], $args[0][1]));
                }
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
                $this->selfReplace($this->writeTarget($args[0][0], $args[0][1], $scope['selfVars']), $content, $line);
            } elseif (($name === 'fwrite' || $name === 'fputs') && isset($args[1]) && isset($scope['handles'][$this->t[$args[0][0]][1]])) {
                $content = $this->classify($args[1][0], $args[1][1], $taint);
                $target = $scope['handles'][$this->t[$args[0][0]][1]];
                if (isset($content['remote']) || isset($content['decoded'])) {
                    if ($target === 'php') {
                        $this->hit('BEH-WRITE-CODE', 'high', $line, 'Untrusted data is written to a code path', 'This pattern is used to drop or restore backdoors.', 'medium');
                    }
                    $this->selfReplace($target, $content, $line);
                }
            } elseif ($name === 'copy' && isset($args[1]) && preg_match('#^(?:https?|ftp)://#i', $this->literalText($args[0][0], $args[0][1]))) {
                $this->selfReplace($this->writeTarget($args[1][0], $args[1][1], $scope['selfVars']), ['remote' => true], $line);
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
                } elseif (strpos($hook, 'wp_ajax_nopriv_') === 0 && isset($args[1])) {
                    $this->openEndpoint('BEH-OPEN-AJAX', 'Unauthenticated AJAX action reaches a sensitive function', $args[1][0], $args[1][1], $line);
                }
            } elseif ($name === 'header' && isset($args[0])) {
                $value = $this->t[$args[0][0]][1];
                if (preg_match('#content-type:\s*(application|text)/(x-)?javascript#i', $value)) {
                    $scope['jsHeader'] = $scope['jsHeader'] ?? $line;
                }
                if (stripos($value, 'location:') !== false) {
                    $this->noteCloakAction($scope, $line);
                }
            }
            $this->menuCall($name, $args, $line);
            if (($name === 'wp_create_user' || $name === 'wp_insert_user') && $scope['adminLine'] === null) {
                $scope['adminLine'] = $line;
            }
        }

        $this->flushScope($scope);
        $this->fileLevel($userHideLine);
        return array_merge(
            array_values($this->hits),
            (new ObfuscationAnalyzer())->analyze($this->t, $this->lines),
            (new WebshellAnalyzer())->analyze($this->t, $this->lines)
        );
    }

    private static function freshScope(): array
    {
        return ['source' => false, 'adminLine' => null, 'adminLiteral' => false, 'jsHeader' => null, 'remoteEcho' => false,
            'userAgent' => false, 'crawler' => false, 'cloakLine' => null, 'authCookie' => null, 'fixedLogin' => false, 'authCheck' => false, 'pwdVars' => [], 'fixedPaths' => [], 'selfVars' => [], 'handles' => []];
    }

    /** Says whether a path is this very file ("self"), another PHP file ("php"), or neither. */
    private function writeTarget(int $start, int $end, array $selfVars): ?string
    {
        for ($k = $start; $k <= $end && $k < $this->n; $k++) {
            [$id, $text] = $this->t[$k];
            // dirname(__FILE__) and __FILE__ . '.log' name other files.
            $alone = $this->text($k - 1) !== '.' && $this->text($k + 1) !== '.' && ($this->text($k + 1) !== ')' || $this->text($k + 2) !== '.');
            if ($id === T_VARIABLE && isset($selfVars[$text]) && $start === $end) {
                return 'self';
            }
            $server = $text === '$_SERVER' && $this->text($k + 1) === '[' && in_array($this->unquote((string) $this->text($k + 2)), ['SCRIPT_FILENAME', 'PHP_SELF', 'SCRIPT_NAME'], true);
            if (($id === T_FILE || $server) && $alone) {
                $wrap = $k > $start && $this->text($k - 1) === '(' ? $this->name($k - 2) : null;
                if ($k === $start || $wrap === 'basename' || $wrap === 'realpath') {
                    return 'self';
                }
            }
        }
        $path = $this->literalText($start, $end);
        if ($this->ownName !== null && $path !== '' && strtolower(basename($path)) === $this->ownName && $this->ownName !== 'index.php') {
            return 'self';
        }
        return preg_match('/\.(?:php\d?|phtml)$/i', $path) ? 'php' : null;
    }

    private function selfReplace(?string $target, array $content, int $line): void
    {
        if ($target === 'self' && (isset($content['remote']) || isset($content['request']))) {
            $this->hit('BEH-SELF-REPLACE', 'critical', $line, 'Script downloads code and overwrites itself', 'The real payload replaces this file when it first runs, or whenever the attacker changes it.', 'high');
        }
    }

    /** Collects literal admin page names, to spot a plugin that registers a page and then removes it. */
    private function menuCall(string $name, array $args, int $line): void
    {
        $slugAt = ['add_menu_page' => 3, 'add_submenu_page' => 4, 'add_options_page' => 3, 'add_management_page' => 3, 'add_plugins_page' => 3, 'add_users_page' => 3, 'add_theme_page' => 3];
        $removeAt = ['remove_menu_page' => 0, 'remove_submenu_page' => 1];
        $at = $slugAt[$name] ?? $removeAt[$name] ?? null;
        if ($at === null || !isset($args[$at])) {
            return;
        }
        $slug = $this->fold($args[$at][0], $args[$at][1]);
        if ($slug !== null && isset($slugAt[$name])) {
            // Hidden setup wizards are normally registered under the dashboard, not as settings pages.
            $settings = $name !== 'add_submenu_page' || $this->fold($args[0][0], $args[0][1]) === 'options-general.php';
            $this->menuAdded[$slug] = $settings || !empty($this->menuAdded[$slug]);
        } elseif ($slug !== null) {
            $parent = $name === 'remove_submenu_page' ? $this->fold($args[0][0], $args[0][1]) : null;
            // WordPress repeats a menu as its own first entry, and removing that copy hides nothing.
            if ($parent !== $slug) {
                $this->menuRemoved[$slug] = [$line, $parent === 'options-general.php'];
            }
        }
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
        if ($scope['cloakLine'] !== null) {
            $this->hit('BEH-CLOAKING', 'critical', $scope['cloakLine'], 'Code serves different content to search engines', 'Cloaking routers show spam to crawlers while visitors see a normal site.', 'medium');
        }
        if ($scope['authCookie'] !== null) {
            $admin = ($scope['adminLiteral'] || $scope['fixedLogin']) && !$scope['authCheck'];
            $component = $admin ? 'high' : ($scope['source'] && !$scope['authCheck'] ? 'medium' : 'low');
            $this->hit('BEH-AUTO-LOGIN', 'critical', $scope['authCookie'], 'Code logs a visitor in without a password', 'Tiny auto-login files give attackers admin access. Login and membership plugins also use this call, so check its location.', $component);
        }
    }

    private function noteCloakAction(array &$scope, int $line): void
    {
        if ($scope['userAgent'] && $scope['crawler'] && $scope['cloakLine'] === null) {
            $scope['cloakLine'] = $line;
        }
    }

    /** Backdoor patterns that depend on a single function call and its arguments. */
    private function backdoorCall(string $name, array $args, int $open, int $close, int $line, array $taint, array &$scope): void
    {
        if (isset(self::AUTH_CHECKS[$name])) {
            $scope['authCheck'] = true;
        }
        if ($name === 'wp_set_auth_cookie') {
            $scope['authCookie'] = $scope['authCookie'] ?? $line;
            if (isset($args[0]) && $args[0][0] === $args[0][1] && $this->t[$args[0][0]][0] === T_LNUMBER) {
                $scope['fixedLogin'] = true;
            }
        } elseif (($name === 'unserialize' || $name === 'maybe_unserialize') && isset($args[0])) {
            $safe = isset($args[1]) && preg_match('/allowed_classes[\'"]\s*=>\s*false/i', $this->sourceText($args[1][0], $args[1][1]));
            if (!$safe && isset($this->classify($args[0][0], $args[0][1], $taint)['request'])) {
                $this->hit('BEH-OBJECT-INJECTION', 'high', $line, 'Request data reaches unserialize()', 'Crafted serialized objects can lead to code execution.', 'medium');
            }
        } elseif (($name === 'mail' || $name === 'wp_mail') && count($args) >= 3) {
            $to = $this->classify($args[0][0], $args[0][1], $taint);
            $body = $this->classify($args[1][0], $args[2][1], $taint);
            if (isset($to['request'], $body['request'])) {
                $this->hit('BEH-MAILER', 'high', $line, 'Request data controls both the recipient and the message', 'This turns the site into an open mail relay for spam or phishing.', 'low');
            }
        } elseif ($name === 'register_rest_route') {
            $this->restRoute($open, $close, $line);
        } elseif ($name === 'load_template' && isset($args[0])) {
            $this->loaderPath($args[0][0], $args[0][1], $line);
        }
        if (in_array($name, ['file_get_contents', 'fopen', 'readfile'], true) && isset($args[0])) {
            $path = $this->literalText($args[0][0], $args[0][1]);
            if (preg_match('#(?:phar|compress\.zlib|compress\.bzip2)://#i', $path) && preg_match(self::MEDIA_PATH, $path)) {
                $this->hit('BEH-STREAM-LOADER', 'high', $line, 'Compressed data is read from a media file', 'Payloads are hidden in images and unpacked through stream wrappers.', 'medium');
            }
        }
        if ((isset(self::SYSTEM_WRITERS[$name]) || isset(self::COMMANDS[$name])) && $args !== []) {
            $text = $this->literalText($open + 1, $close - 1);
            if (preg_match(self::SYSTEM_PERSISTENCE, $text) || (isset(self::COMMANDS[$name]) && preg_match('/\bcrontab\b/i', $text))) {
                $this->hit('BEH-SYSTEM-PERSISTENCE', 'critical', $line, 'Code changes SSH keys, cron, or shell startup files', 'This keeps attacker access even after the site is cleaned.', 'high');
            }
        }
        if (isset(self::EXFIL[$name]) && $this->readsPassword($open + 1, $close - 1, $scope['pwdVars'])) {
            $this->hit('BEH-CREDENTIAL-THEFT', 'critical', $line, 'Login passwords are sent or stored', 'Malware captures admin passwords at login and sends them to the attacker.', 'medium');
        }
    }

    private function readsPassword(int $start, int $end, array $vars): bool
    {
        for ($k = $start; $k <= $end && $k < $this->n; $k++) {
            if ($this->t[$k][0] !== T_VARIABLE) {
                continue;
            }
            $text = $this->t[$k][1];
            if (isset($vars[$text])) {
                return true;
            }
            if (($text === '$_POST' || $text === '$_REQUEST') && $this->text($k + 1) === '['
                && ($this->t[$k + 2][0] ?? 0) === T_CONSTANT_ENCAPSED_STRING && $this->unquote($this->t[$k + 2][1]) === 'pwd') {
                return true;
            }
        }
        return false;
    }

    private function loaderPath(int $start, int $end, int $line): void
    {
        $path = $this->literalText($start, $end);
        if (stripos($path, 'phar://') === 0 && $this->mapsOwnPhar()) {
            return;
        }
        if (preg_match(self::LOADER_WRAPPERS, $path)) {
            $this->hit('BEH-STREAM-LOADER', 'critical', $line, 'Code is loaded through a PHP stream wrapper', 'Wrappers can run a payload hidden in an image or encoded data.', 'high');
        } elseif (preg_match(self::MEDIA_PATH, trim($path))) {
            $this->hit('BEH-INCLUDE-MEDIA', 'high', $line, 'A media or data file is included as PHP', 'Payloads are often stored in files that do not look like code.', 'medium');
        }
    }

    /** A PHAR stub loads from its own archive, which is how PHAR files normally work. */
    private function mapsOwnPhar(): bool
    {
        foreach ($this->t as [$id, $text]) {
            if ($id === T_STRING && strtolower($text) === 'mapphar') {
                return true;
            }
        }
        return false;
    }

    /** Joins the literal strings in a range, including variables holding a known string. */
    private function literalText(int $start, int $end): string
    {
        $out = '';
        for ($k = $start; $k <= $end && $k < $this->n; $k++) {
            [$id, $text] = $this->t[$k];
            if ($id === T_CONSTANT_ENCAPSED_STRING) {
                $out .= $this->unquote($text);
            } elseif ($id === T_ENCAPSED_AND_WHITESPACE) {
                $out .= $text;
            } elseif ($id === T_VARIABLE && isset($this->liveStrings[$text])) {
                $out .= $this->liveStrings[$text];
            }
        }
        return $out;
    }

    private function sourceText(int $start, int $end): string
    {
        $out = '';
        for ($k = $start; $k <= $end && $k < $this->n; $k++) {
            $out .= $this->t[$k][1];
        }
        return $out;
    }

    private function restRoute(int $open, int $close, int $line): void
    {
        for ($k = $open + 1; $k < $close; $k++) {
            if ($this->t[$k][0] !== T_CONSTANT_ENCAPSED_STRING || $this->unquote($this->t[$k][1]) !== 'permission_callback'
                || ($this->t[$k + 1][0] ?? 0) !== T_DOUBLE_ARROW || ($this->t[$k + 2][0] ?? 0) !== T_CONSTANT_ENCAPSED_STRING
                || $this->unquote($this->t[$k + 2][1]) !== '__return_true') {
                continue;
            }
            $array = $this->enclosingArray($k, $open);
            $arrayEnd = $this->closeOf($array);
            $depth = 0;
            for ($c = $array + 1; $c < $arrayEnd; $c++) {
                $text = $this->t[$c][0] === 0 ? $this->t[$c][1] : null;
                if ($text === '(' || $text === '[') {
                    $depth++;
                } elseif ($text === ')' || $text === ']') {
                    $depth--;
                } elseif ($depth === 0 && $this->t[$c][0] === T_CONSTANT_ENCAPSED_STRING && $this->unquote($this->t[$c][1]) === 'callback'
                    && ($this->t[$c + 1][0] ?? 0) === T_DOUBLE_ARROW) {
                    $this->openEndpoint('BEH-OPEN-ROUTE', 'Public REST route reaches a sensitive function', $c + 2, $this->valueEnd($c + 2, $arrayEnd), $line);
                    break;
                }
            }
        }
    }

    private function enclosingArray(int $k, int $floor): int
    {
        $depth = 0;
        for ($b = $k - 1; $b > $floor; $b--) {
            $text = $this->t[$b][0] === 0 ? $this->t[$b][1] : null;
            if ($text === ')' || $text === ']') {
                $depth++;
            } elseif ($text === '(' || $text === '[') {
                if ($depth === 0) {
                    return $b;
                }
                $depth--;
            }
        }
        return $floor;
    }

    private function valueEnd(int $start, int $limit): int
    {
        $depth = 0;
        for ($k = $start; $k < $limit; $k++) {
            $text = $this->t[$k][0] === 0 ? $this->t[$k][1] : null;
            if ($text === '(' || $text === '[' || $text === '{') {
                $depth++;
            } elseif ($text === ')' || $text === ']' || $text === '}') {
                $depth--;
            } elseif ($text === ',' && $depth === 0) {
                return $k - 1;
            }
        }
        return $limit - 1;
    }

    private function openEndpoint(string $rule, string $title, int $start, int $end, int $line): void
    {
        $body = $this->callbackBody($start, $end);
        if ($body === null) {
            return;
        }
        $sensitive = false;
        for ($k = $body[0]; $k <= $body[1]; $k++) {
            if ($this->t[$k][0] === T_EVAL) {
                $sensitive = true;
                continue;
            }
            $name = $this->name($k);
            if ($name === null || !$this->isCall($k)) {
                continue;
            }
            if (isset(self::AUTH_CHECKS[$name])) {
                return;
            }
            if (isset(self::OPEN_ROUTE_SINKS[$name])) {
                $sensitive = true;
            }
        }
        if ($sensitive) {
            $this->hit($rule, 'critical', $line, $title, 'Anyone can reach this code without logging in, and no capability or nonce check was found.', 'medium');
        }
    }

    /** Finds the body of an inline closure, or of a named function in this file. */
    private function callbackBody(int $start, int $end): ?array
    {
        $name = null;
        for ($k = $start; $k <= $end; $k++) {
            $id = $this->t[$k][0];
            if ($id === T_FUNCTION) {
                return $this->bodyOf($k);
            }
            if ($id === T_FN) {
                return [$k, $end];
            }
            if ($id === T_CONSTANT_ENCAPSED_STRING) {
                $name = strtolower($this->unquote($this->t[$k][1]));
            }
        }
        if ($name === null) {
            return null;
        }
        if ($this->functions === null) {
            $this->functions = [];
            for ($k = 0; $k < $this->n; $k++) {
                if ($this->t[$k][0] === T_FUNCTION) {
                    $next = $this->text($k + 1) === '&' ? $k + 2 : $k + 1;
                    if (($this->t[$next][0] ?? 0) === T_STRING) {
                        $this->functions[strtolower($this->t[$next][1])] = $k;
                    }
                }
            }
        }
        return isset($this->functions[$name]) ? $this->bodyOf($this->functions[$name]) : null;
    }

    private function bodyOf(int $function): ?array
    {
        $open = $function + 1;
        while ($open < $this->n && $this->text($open) !== '{') {
            if ($this->text($open) === ';') {
                return null;
            }
            $open++;
        }
        $depth = 0;
        for ($k = $open; $k < $this->n; $k++) {
            $id = $this->t[$k][0];
            $text = $id === 0 ? $this->t[$k][1] : null;
            if ($text === '{' || $id === T_CURLY_OPEN || $id === T_DOLLAR_OPEN_CURLY_BRACES) {
                $depth++;
            } elseif ($text === '}' && --$depth === 0) {
                return [$open, $k];
            }
        }
        return $open < $this->n ? [$open, $this->n - 1] : null;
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

    /** A path built from a constant stays rooted there, even after passing through apply_filters(). */
    private function keepsFixedBase(int $start, int $end, array $fixed): bool
    {
        if ($this->hasFixedBase($start)) {
            return true;
        }
        if ($this->name($start) !== 'apply_filters') {
            return false;
        }
        for ($k = $start; $k <= $end && $k < $this->n; $k++) {
            if ($this->t[$k][0] === T_VARIABLE && isset($fixed[$this->t[$k][1]])) {
                return true;
            }
        }
        return false;
    }

    private function isFixedVariable(int $start, array $fixed): bool
    {
        while ($this->text($start) === '(') {
            $start++;
        }
        return ($this->t[$start][0] ?? 0) === T_VARIABLE && isset($fixed[$this->t[$start][1]]) && in_array($this->text($start + 1), [')', ';'], true);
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

    private function fileLevel(?int $userHideLine): void
    {
        foreach ($this->menuRemoved as $slug => [$line, $settings]) {
            if (!empty($this->menuAdded[$slug])) {
                $this->hit('BEH-HIDE-MENU', 'medium', $line, 'Plugin removes its own settings page from the menu', 'The page still works for anyone who knows its address. Malware does this so the owner does not notice it.', $settings ? 'medium' : 'low');
            }
        }
        if ($userHideLine !== null) {
            if ($this->excludesAccounts()) {
                $this->hit('BEH-HIDE-USER', 'medium', $userHideLine, 'Code excludes accounts from the admin user list', 'This filter can hide accounts. Check the users table directly.');
            } else {
                $this->hit('BEH-USER-LIST-FILTER', 'low', $userHideLine, 'Code filters the admin user list', 'Usually harmless, but confirm that it does not hide accounts.');
            }
        }
    }

    /** Looks for SQL that filters out specific accounts, which is how user-hiding malware works. */
    private function excludesAccounts(): bool
    {
        foreach ($this->t as [$id, $text]) {
            if (($id === T_CONSTANT_ENCAPSED_STRING || $id === T_ENCAPSED_AND_WHITESPACE)
                && preg_match('/\b(?:user_login|user_email|user_nicename|ID)\b[`\'"\s]*(?:!=|<>|(?i:NOT\s+(?:IN|LIKE))\b)/', $text)) {
                return true;
            }
        }
        return false;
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
        } elseif (isset($callee['decoded'], $strings[$text]) && isset(self::HARMLESS_CODECS[strtolower($strings[$text])])) {
            $this->hit('BEH-DYNAMIC-CALL', 'low', $line, 'Disguised call to ' . strtolower($strings[$text]) . '()', 'The name is hidden, but this function only compresses or encodes data.');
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
            if ($id === 0 && $text === '$') {
                if (isset(self::SOURCES['$' . $this->variableVariable($k)])) {
                    $out['request'] = true;
                    $out['direct'] = true;
                }
                continue;
            }
            if ($id === T_VARIABLE) {
                if (isset(self::SOURCES[$text])) {
                    $out['request'] = true;
                    if ($k > $unknownUntil) {
                        $out['direct'] = true;
                    }
                } elseif ($text === '$GLOBALS') {
                    if ($this->text($k + 1) === '[' && ($this->t[$k + 2][0] ?? 0) === T_CONSTANT_ENCAPSED_STRING
                        && isset(self::SOURCES['$' . $this->unquote($this->t[$k + 2][1])])) {
                        $out['request'] = true;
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
                // $f(...) decodes data when $f is known to hold the name of a decoder.
                if ($this->text($k + 1) === '(' && isset($this->liveStrings[$text], self::DECODERS[strtolower($this->liveStrings[$text])])) {
                    $out['decoded'] = true;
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

    /** Resolves $$name and ${'name'} when the target is a known string. */
    private function variableVariable(int $k): string
    {
        $next = $this->t[$k + 1] ?? null;
        if ($next === null) {
            return '';
        }
        if ($next[0] === T_VARIABLE) {
            return (string) ($this->liveStrings[$next[1]] ?? '');
        }
        if ($next[1] === '{' && ($this->t[$k + 2][0] ?? 0) === T_CONSTANT_ENCAPSED_STRING && $this->text($k + 3) === '}') {
            return $this->unquote($this->t[$k + 2][1]);
        }
        return '';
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

    /**
     * Works out the text of an expression made only of literals, variables with known text, concatenation,
     * and simple string functions. The functions are reimplemented here, so scanned code never runs.
     */
    private function fold(int $start, int $end, int $level = 0): ?string
    {
        if ($start > $end || $level > self::MAX_FOLD_DEPTH) {
            return null;
        }
        $out = null;
        $depth = 0;
        $part = $start;
        for ($k = $start; $k <= $end + 1; $k++) {
            $text = $k <= $end && $this->t[$k][0] === 0 ? $this->t[$k][1] : null;
            if ($text === '(') {
                $depth++;
            } elseif ($text === ')') {
                $depth--;
            }
            if ($k > $end || ($text === '.' && $depth === 0)) {
                $piece = $this->foldTerm($part, $k - 1, $level);
                if ($piece === null || ($out !== null && !$this->foldFits(strlen($out) + strlen($piece)))) {
                    return null;
                }
                $out = $out === null ? $piece : $out . $piece;
                $part = $k + 1;
            }
        }
        return $out;
    }

    private function foldFits(int $bytes): bool
    {
        if ($bytes > self::MAX_FOLD_BYTES || $this->folded + $bytes > self::MAX_FOLD_TOTAL) {
            return false;
        }
        $this->folded += $bytes;
        return true;
    }

    private function foldTerm(int $start, int $end, int $level): ?string
    {
        while ($start < $end && $this->text($start) === '@') {
            $start++;
        }
        if ($start > $end) {
            return null;
        }
        [$id, $text] = $this->t[$start];
        if ($start === $end) {
            return $id === T_CONSTANT_ENCAPSED_STRING ? $this->unquote($text) : ($id === T_VARIABLE ? $this->liveStrings[$text] ?? null : null);
        }
        if ($id === 0 && $text === '(' && $this->closeOf($start) === $end) {
            return $this->fold($start + 1, $end - 1, $level + 1);
        }
        $name = $id === T_VARIABLE ? strtolower($this->liveStrings[$text] ?? '') : (string) $this->name($start);
        if ($name === '' || $this->text($start + 1) !== '(' || $this->closeOf($start + 1) !== $end) {
            return null;
        }
        if ($name === 'chr' && $end === $start + 3 && $this->t[$start + 2][0] === T_LNUMBER) {
            return chr(intval($this->t[$start + 2][1], 0) % 256);
        }
        if ($name === 'str_replace' || $name === 'str_ireplace') {
            return $this->foldReplace($this->splitArgs($start + 1, $end), $name === 'str_ireplace', $level);
        }
        if (!in_array($name, ['strrev', 'str_rot13', 'base64_decode', 'hex2bin', 'strtolower'], true)) {
            return null;
        }
        $inner = $this->fold($start + 2, $end - 1, $level + 1);
        if ($inner === null || !$this->foldFits(strlen($inner))) {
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
        }
        return strtolower($inner);
    }

    /** str_replace("x", "", "bxasxe64") with known text in every argument. */
    private function foldReplace(array $args, bool $ignoreCase, int $level): ?string
    {
        if (count($args) !== 3) {
            return null;
        }
        $known = [];
        foreach ($args as [$start, $end]) {
            $value = $this->fold($start, $end, $level + 1);
            if ($value === null) {
                return null;
            }
            $known[] = $value;
        }
        [$search, $replace, $subject] = $known;
        if ($search === '') {
            return $this->foldFits(strlen($subject)) ? $subject : null;
        }
        // The size is checked first, because a replacement can multiply the length of the text.
        $count = $ignoreCase ? substr_count(strtolower($subject), strtolower($search)) : substr_count($subject, $search);
        if (!$this->foldFits(max(strlen($subject), strlen($subject) + $count * (strlen($replace) - strlen($search))))) {
            return null;
        }
        return $ignoreCase ? str_ireplace($search, $replace, $subject) : str_replace($search, $replace, $subject);
    }

    private function tokenize(string $code): void
    {
        $this->t = [];
        $line = 1;
        foreach (Util::tokens($code) as $token) {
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

    /** @param string|null $componentSeverity used in a plugin or theme that has no official reference */
    private function hit(string $rule, string $severity, int $line, string $title, string $why, ?string $componentSeverity = null): void
    {
        $key = $rule . ':' . $line;
        $existing = $this->hits[$key] ?? null;
        if ($existing !== null && Finding::SEVERITIES[$existing['severity']] >= Finding::SEVERITIES[$severity]) {
            return;
        }
        $this->hits[$key] = [
            'rule' => $rule,
            'severity' => $severity,
            'component_severity' => $componentSeverity,
            'line' => $line,
            'title' => $title,
            'why' => $why,
            'evidence' => (string) ($this->lines[$line - 1] ?? ''),
        ];
    }
}
