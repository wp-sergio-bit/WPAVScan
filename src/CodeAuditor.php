<?php

namespace WPTriage;

/**
 * Looks for vulnerable code in plugins and themes: the way in, not the malware. Used by --audit-code.
 * Files that match an official release are included, because official releases have vulnerabilities too.
 *
 * Each plugin or theme is analyzed as one unit. Request data is followed through variables, function
 * arguments, and return values, and each problem is rated by who can reach it: anyone, any logged-in
 * user, or only administrators. A nonce is not a permission check, so it never clears a finding.
 */
final class CodeAuditor
{
    const SKIP = '#/(?:vendor|vendors|node_modules|tests?|languages|freemius)/#i';
    const MAX_ROUNDS = 4;
    const MAX_SAME_NAME = 3;
    const MAX_DEPTH = 6;

    const PUBLIC_HOOKS = ['init', 'wp_loaded', 'plugins_loaded', 'after_setup_theme', 'template_redirect', 'parse_request', 'wp', 'admin_init', 'rest_api_init', 'setup_theme'];
    const CAPABILITY = ['current_user_can' => 1, 'user_can' => 1, 'is_super_admin' => 1, 'current_user_can_for_blog' => 1, 'current_user_can_for_site' => 1, 'author_can' => 1];
    const NONCE = ['wp_verify_nonce' => 1, 'check_ajax_referer' => 1, 'check_admin_referer' => 1];
    const MENU_PAGES = ['add_menu_page' => 4, 'add_submenu_page' => 5, 'add_options_page' => 4, 'add_management_page' => 4, 'add_theme_page' => 4, 'add_plugins_page' => 4, 'add_users_page' => 4, 'add_dashboard_page' => 4];
    /** Changes that only administrators should be able to make. */
    const ADMIN_ACTIONS = ['update_option' => 1, 'delete_option' => 1, 'add_option' => 1, 'update_site_option' => 1, 'delete_site_option' => 1, 'wp_delete_post' => 1, 'wp_delete_user' => 1, 'wp_insert_user' => 1, 'wp_create_user' => 1,
        'activate_plugin' => 1, 'activate_plugins' => 1, 'deactivate_plugins' => 1, 'delete_plugins' => 1, 'switch_theme' => 1, 'wp_delete_attachment' => 1, 'wp_set_auth_cookie' => 1];

    const SQL_METHODS = ['query' => 1, 'get_results' => 1, 'get_var' => 1, 'get_row' => 1, 'get_col' => 1];
    const RAW_BUILDERS = ['whereraw' => 1, 'orwhereraw' => 1, 'orderbyraw' => 1, 'havingraw' => 1, 'selectraw' => 1, 'appendrawwhere' => 1];
    const READS = ['readfile' => 1, 'file_get_contents' => 1, 'file' => 1, 'fopen' => 1, 'show_source' => 1, 'highlight_file' => 1, 'parse_ini_file' => 1];
    const DELETES = ['unlink' => 1, 'wp_delete_file' => 1, 'rmdir' => 1];
    const OPTIONS = ['update_option' => 0, 'add_option' => 0, 'delete_option' => 0, 'update_site_option' => 0, 'delete_site_option' => 0, 'update_network_option' => 1];
    const TYPE_CHECKS = ['wp_check_filetype' => 1, 'wp_check_filetype_and_ext' => 1, 'wp_handle_upload' => 1, 'wp_handle_sideload' => 1, 'media_handle_upload' => 1, 'pathinfo' => 1, 'get_allowed_mime_types' => 1, 'in_array' => 1, 'finfo_file' => 1];

    const REST_GETTERS = ['get_param' => 1, 'get_params' => 1, 'get_json_params' => 1, 'get_body_params' => 1, 'get_query_params' => 1, 'get_url_params' => 1, 'get_body' => 1, 'get_file_params' => 1, 'get_header' => 1, 'get_headers' => 1,
        'input' => 1, 'query' => 1, 'body' => 1, 'post' => 1, 'get' => 1, 'all' => 1];
    const ESCAPES = ['esc_sql' => 1, 'addslashes' => 1, 'mysqli_real_escape_string' => 1, 'mysql_real_escape_string' => 1, '_real_escape' => 1, 'real_escape_string' => 1, '_escape' => 1, 'escape' => 1, 'wp_slash' => 1,
        'esc_html' => 1, 'esc_attr' => 1, 'htmlspecialchars' => 1, 'htmlentities' => 1, 'esc_js' => 1];
    const UNSLASH = ['wp_unslash' => 1, 'stripslashes' => 1, 'stripslashes_deep' => 1, 'urldecode' => 1, 'rawurldecode' => 1, 'base64_decode' => 1, 'json_decode' => 1, 'html_entity_decode' => 1, 'htmlspecialchars_decode' => 1];
    /** The value can no longer hold quotes or path separators, but it can still name an option. */
    const NAMES_ONLY = ['sanitize_key' => 1, 'sanitize_file_name' => 1, 'basename' => 1, 'wp_basename' => 1, 'sanitize_title' => 1, 'sanitize_html_class' => 1, 'sanitize_title_with_dashes' => 1, 'wc_sanitize_taxonomy_name' => 1];
    const PASS = ['trim' => 1, 'ltrim' => 1, 'rtrim' => 1, 'strtolower' => 1, 'strtoupper' => 1, 'ucfirst' => 1, 'substr' => 1, 'str_replace' => 1, 'preg_replace' => 1, 'implode' => 1, 'join' => 1, 'explode' => 1, 'array_merge' => 1, 'array_values' => 1,
        'array_unique' => 1, 'array_filter' => 1, 'array_keys' => 1, 'array_slice' => 1, 'array_shift' => 1, 'array_pop' => 1, 'current' => 1, 'reset' => 1, 'end' => 1, 'strval' => 1, 'wp_parse_args' => 1, 'shortcode_atts' => 1, 'maybe_unserialize' => 1,
        'unserialize' => 1, 'parse_str' => 1, 'wp_kses' => 1, 'wp_kses_post' => 1, 'wp_strip_all_tags' => 1, 'strip_tags' => 1, 'esc_url' => 1, 'esc_url_raw' => 1, 'esc_textarea' => 1, 'esc_like' => 1, 'like_escape' => 1, 'nl2br' => 1,
        'wc_clean' => 1, 'map_deep' => 1, 'filter_var' => 1, 'stripcslashes' => 1, 'mb_substr' => 1, 'mb_strtolower' => 1, 'array_map' => 1, 'wp_normalize_path' => 1, 'trailingslashit' => 1, 'untrailingslashit' => 1, 'preg_split' => 1, 'compact' => 0];
    const VALIDATORS = ['in_array' => 0, 'array_key_exists' => 0, 'is_numeric' => 0, 'ctype_digit' => 0, 'ctype_alnum' => 0, 'validate_file' => 0, 'realpath' => 0, 'preg_match' => 1, 'array_search' => 0, 'wp_verify_nonce' => 0, 'is_uploaded_file' => 0];
    const SQL_WORDS = '/\b(?:select|insert\s+into|update|delete\s+from|where|and|or|order\s+by|group\s+by|limit|like|set|in|from|values|join|having)\b|[`=]\s*$/i';

    private $report;
    private $progress;

    // One plugin or theme.
    private $scopes = [];
    private $byName = [];
    private $callers = [];
    private $helpers = [];
    private $hooks = [];
    private $routes = [];
    private $guards = [];

    // One file.
    private $t = [];
    private $n = 0;
    private $lines = [];
    private $path = '';
    private $class = '';
    private $props = [];
    private $consts = [];
    private $scope;

    public function __construct(Report $report, ?Progress $progress = null)
    {
        $this->report = $report;
        $this->progress = $progress ?? Progress::off();
    }

    public function audit(array $files): void
    {
        $groups = [];
        $total = 0;
        foreach ($files as $path => $file) {
            $path = (string) $path;
            if ($file['link'] || !preg_match('/\.(?:php|inc|phtml)$/i', $path) || preg_match(self::SKIP, $path)) {
                continue;
            }
            $root = Util::componentRoot($path);
            if ($root === null) {
                if (Util::referenceRoot($path) === 'core/' || strpos($path, 'wp-content/uploads/') === 0 || strpos($path, 'wp-config') === 0) {
                    continue;
                }
                $root = dirname($path) . '/';
            }
            $groups[$root][$path] = $file;
            $total++;
        }
        $done = 0;
        foreach ($groups as $group) {
            $this->scopes = $this->byName = $this->callers = $this->helpers = $this->hooks = $this->routes = $this->guards = [];
            foreach ($group as $path => $file) {
                $this->progress->update(++$done, $total, $path);
                $this->file($path, $file);
            }
            // Functions that return request data are only known now, so files that call them are read again.
            // The second round covers a wrapper around a wrapper.
            for ($round = 0, $known = 0; $round < 2; $round++) {
                $this->returnHelpers();
                if (count($this->helpers) === $known) {
                    break;
                }
                $known = count($this->helpers);
                $names = [];
                foreach (array_keys($this->helpers) as $helper) {
                    $names[preg_quote(substr((string) strrchr($helper, ':'), 1), '/')] = true;
                }
                $pattern = '/\b(?:' . implode('|', array_keys($names)) . ')\s*\(/i';
                foreach ($group as $path => $file) {
                    $this->file($path, $file, $pattern);
                }
            }
            $this->link();
            $this->conclude();
        }
        $count = count($this->report->auditFindings());
        $this->report->stats['code_audit'] = Progress::plural($total, 'plugin and theme file') . ' checked, ' . number_format($count) . ' possible ' . ($count === 1 ? 'weakness' : 'weaknesses');
    }

    // ---- Reading one file ----

    private function file(string $path, array $file, ?string $onlyIf = null): void
    {
        if ($file['size'] > Util::MAX_FILE_BYTES) {
            $this->report->gap('Some files exceed 5 MB and were left out of the code audit.');
            return;
        }
        $code = Util::read($file['abs']);
        if ($code === null || strpos($code, '<?') === false || ($onlyIf !== null && !preg_match($onlyIf, $code))) {
            return;
        }
        $this->tokenize($code);
        $this->lines = preg_split('/\R/', $code);
        $this->path = $path;
        $this->class = '';
        $this->props = [];
        $this->consts = [];
        $this->walk($path . '#0');
    }

    private function walk(string $top): void
    {
        $stack = [];
        $classes = [];
        $depth = 0;
        $this->open($top, '', []);
        for ($i = 0; $i < $this->n; $i++) {
            [$id, $text, $line] = $this->t[$i];
            if ($text === '{' || $id === T_CURLY_OPEN || $id === T_DOLLAR_OPEN_CURLY_BRACES) {
                $depth++;
                continue;
            }
            if ($id === 0 && $text === '}') {
                $depth--;
                if ($stack !== [] && end($stack)[1] === $depth) {
                    $this->scope = array_pop($stack)[0];
                }
                if ($classes !== [] && end($classes)[1] === $depth) {
                    $this->class = array_pop($classes)[0];
                    $this->props = [];
                }
                continue;
            }
            if (($id === T_CLASS || $id === T_TRAIT) && ($this->t[$i - 1][0] ?? 0) !== T_DOUBLE_COLON) {
                $classes[] = [$this->class, $depth];
                $this->class = ($this->t[$i + 1][0] ?? 0) === T_STRING ? strtolower($this->t[$i + 1][1]) : '';
                $this->props = [];
                $i = $this->bodyStart($i) - 1;
                continue;
            }
            if ($id === T_FUNCTION && ($this->t[$i - 1][0] ?? 0) !== T_USE) {
                $body = $this->bodyStart($i);
                if ($body >= $this->n || $this->text($body) !== '{') {
                    $i = $body;
                    continue;
                }
                $at = $this->text($i + 1) === '&' ? $i + 2 : $i + 1;
                $name = ($this->text($at) !== '(') ? strtolower((string) $this->text($at)) : '';
                $stack[] = [$this->scope, $depth];
                $this->open($this->path . '#' . $i, $name, $this->parameters($name === '' ? $at : $at + 1));
                $i = $body - 1;
                continue;
            }
            $this->token($i, $id, $text, $line);
        }
    }

    private function open(string $id, string $name, array $params): void
    {
        $taint = [];
        $request = [];
        foreach ($params as $index => [$param, $type]) {
            if ($type === 'request' || $param === '$request') {
                $request[$param] = true;
            } elseif ($type !== 'safe') {
                $taint[$param] = [$index . ':raw' => true];
            }
        }
        $this->scopes[$id] = ['name' => $name, 'class' => $this->class, 'path' => $this->path, 'calls' => [], 'capability' => false, 'nonce' => false, 'typeCheck' => false,
            'found' => [], 'paramSinks' => [], 'passes' => [], 'returns' => [], 'admin' => []];
        if ($name !== '') {
            $this->byName[$name][$id] = $this->class;
        }
        $this->scope = ['id' => $id, 'taint' => $taint, 'request' => $request, 'valid' => [], 'case' => 0, 'setIn' => []];
    }

    /** @return array<int,array{0:string,1:string}> */
    private function parameters(int $open): array
    {
        $out = [];
        foreach ($this->split($open, $this->closeOf($open)) as [$s, $e]) {
            $type = '';
            for ($k = $s; $k <= $e; $k++) {
                if ($this->t[$k][0] === T_VARIABLE) {
                    $out[] = [$this->t[$k][1], preg_match('/request/i', $type) ? 'request' : (preg_match('/^\??(?:int|bool|float|callable|\\\\?closure)$/i', $type) ? 'safe' : '')];
                    break;
                }
                $type .= $this->t[$k][1];
            }
        }
        return $out;
    }

    private function token(int $i, int $id, string $text, int $line): void
    {
        $me = &$this->scopes[$this->scope['id']];
        if ($id === T_VARIABLE) {
            $this->assignment($i, $text);
            return;
        }
        if ($id === T_FOREACH && $this->text($i + 1) === '(') {
            $close = $this->closeOf($i + 1);
            for ($as = $i + 2; $as < $close && $this->t[$as][0] !== T_AS; $as++);
            $flow = $this->flow($i + 2, $as - 1);
            for ($k = $as + 1; $k < $close; $k++) {
                if ($this->t[$k][0] === T_VARIABLE) {
                    $this->set($this->t[$k][1], $flow, false);
                }
            }
            return;
        }
        if ($id === T_CASE || $id === T_DEFAULT) {
            $this->scope['case']++;
            return;
        }
        if ($id === T_RETURN) {
            $me['returns'] += $this->flow($i + 1, $this->statementEnd($i + 1));
            return;
        }
        if (in_array($id, [T_INCLUDE, T_INCLUDE_ONCE, T_REQUIRE, T_REQUIRE_ONCE], true)) {
            $end = $this->statementEnd($i + 1);
            $this->sink('VULN-FILE-INCLUDE', $this->flow($i + 1, $end), $line, 'Request data chooses which file is run', false);
            return;
        }
        if ($id === T_ISSET && $this->text($i + 1) === '(') {
            // isset($allowed[$x]) is an allow list check on $x.
            for ($k = $i + 2, $close = $this->closeOf($i + 1); $k < $close; $k++) {
                if ($this->text($k) === '[' && ($this->t[$k + 1][0] ?? 0) === T_VARIABLE && !isset(BehaviorAnalyzer::SOURCES[$this->text($k - 1)])) {
                    $this->validated($k + 1, $this->closeOf($k) - 1);
                }
            }
            return;
        }
        $name = $this->callName($i);
        if ($name !== null) {
            $this->call($i, $name, $line);
        }
    }

    private function assignment(int $i, string $var): void
    {
        $k = $i + 1;
        $prop = false;
        if ($var === '$this' && $this->isMember($k) && ($this->t[$k + 1][0] ?? 0) === T_STRING) {
            $var = '$this->' . $this->t[$k + 1][1];
            $k += 2;
            $prop = true;
        }
        $element = false;
        while ($this->text($k) === '[') {
            $k = $this->closeOf($k) + 1;
            $element = true;
        }
        $op = $this->t[$k] ?? [0, '', 0];
        if ($op[1] !== '=' && $op[1] !== '.=' && $op[1] !== '??=') {
            return;
        }
        $end = $this->statementEnd($k + 1);
        $flow = $this->flow($k + 1, $end);
        if (preg_match('/allowed\w*(?:ext|type|mime)|(?:ext|type|mime)\w*allowed/i', $var) && !$prop) {
            $this->sink('VULN-FILE-UPLOAD', array_filter($flow, function ($label) {
                return strncmp($label, 'S:', 2) === 0;
            }, ARRAY_FILTER_USE_KEY), $op[2], 'The request chooses which file types may be uploaded', false);
        }
        $this->set($var, $flow, $element || $op[1] !== '=');
    }

    private function set(string $var, array $flow, bool $merge): void
    {
        if (strncmp($var, '$this->', 7) === 0) {
            $flow = array_filter($flow, function ($label) {
                return strncmp($label, 'S:', 2) === 0;
            }, ARRAY_FILTER_USE_KEY);
            $this->props[$var] = $merge || $flow === [] ? ($this->props[$var] ?? []) + $flow : $flow;
            return;
        }
        // Only one case of a switch runs, so a harmless value in one does not replace request data from another.
        $merge = $merge || ($flow === [] && ($this->scope['setIn'][$var] ?? 0) !== $this->scope['case'] && ($this->scope['setIn'][$var] ?? 0) > 0);
        if ($flow !== []) {
            $this->scope['setIn'][$var] = $this->scope['case'];
        }
        if ($merge) {
            $flow += $this->scope['taint'][$var] ?? [];
        } else {
            unset($this->scope['valid'][$var], $this->scope['request'][$var]);
        }
        if ($flow === []) {
            unset($this->scope['taint'][$var]);
        } else {
            $this->scope['taint'][$var] = $flow;
        }
    }

    private function validated(int $s, int $e): void
    {
        $source = '';
        for ($k = $s; $k <= $e; $k++) {
            $source .= $this->t[$k][1];
        }
        $this->scope['valid'][$source] = true;
    }

    private function call(int $i, string $name, int $line): void
    {
        $me = &$this->scopes[$this->scope['id']];
        $open = $i + 1;
        $close = $this->closeOf($open);
        $args = $this->split($open, $close);
        $member = $this->isMember($i - 1);
        $class = '';
        if (($this->t[$i - 1][0] ?? 0) === T_NEW) {
            $class = $name;
            $name = '__construct';
        } elseif ($member) {
            $owner = strtolower((string) $this->text($i - 2));
            $class = in_array($owner, ['$this', 'self', 'static', 'parent'], true) ? $this->class : (($this->t[$i - 1][0] ?? 0) === T_DOUBLE_COLON ? ltrim((string) strrchr('\\' . $owner, '\\'), '\\') : '?');
        }
        if (!$member) {
            $me['capability'] = $me['capability'] || isset(self::CAPABILITY[$name]);
            $me['nonce'] = $me['nonce'] || isset(self::NONCE[$name]);
            $me['typeCheck'] = $me['typeCheck'] || isset(self::TYPE_CHECKS[$name]);
            if (isset(self::ADMIN_ACTIONS[$name])) {
                $me['admin'][$name] = $me['admin'][$name] ?? [$line, trim((string) ($this->lines[$line - 1] ?? ''))];
            }
            if (isset(self::VALIDATORS[$name], $args[self::VALIDATORS[$name]])) {
                [$s, $e] = $args[self::VALIDATORS[$name]];
                $this->validated($s, $e);
            }
            if ($name === 'add_action' || $name === 'add_filter') {
                $this->hook($args);
            } elseif (isset(self::MENU_PAGES[$name], $args[self::MENU_PAGES[$name]])) {
                $this->hooks[] = ['admin', $this->callback($args[self::MENU_PAGES[$name]][0], $args[self::MENU_PAGES[$name]][1])];
            } elseif ($name === 'register_rest_route') {
                $this->route($open, $close, $line);
            } elseif ($name === 'define' && isset($args[1]) && ($this->t[$args[0][0]][0] ?? 0) === T_CONSTANT_ENCAPSED_STRING) {
                $this->consts[$this->unquote($this->t[$args[0][0]][1])] = $this->flow($args[1][0], $args[1][1]);
            }
        }
        $this->sinks($i, $name, $args, $member, $line);

        $flows = [];
        foreach ($args as $index => [$s, $e]) {
            $flow = $this->flow($s, $e);
            if ($flow !== []) {
                $flows[$index] = $flow;
            }
        }
        $key = $class . '::' . $name;
        $me['calls'][$key] = [$name, $class];
        if ($flows !== []) {
            $me['passes'][] = [$name, $class, $flows, $line];
        }
    }

    private function sinks(int $i, string $name, array $args, bool $member, int $line): void
    {
        if (!isset($args[0])) {
            return;
        }
        $flow = function (int $index) use ($args): array {
            return isset($args[$index]) ? $this->flow($args[$index][0], $args[$index][1]) : [];
        };
        if ($member) {
            $owner = strtolower(ltrim((string) $this->text($i - 2), '$'));
            if (isset(self::SQL_METHODS[$name]) && preg_match('/^_?(?:wp)?db$/', $owner)) {
                $this->sink('VULN-SQL-INJECTION', $flow(0), $line, 'Request data becomes part of an SQL query', true);
            } elseif (isset(self::RAW_BUILDERS[$name])) {
                $last = [];
                foreach (array_keys($args) as $index) {
                    $last += array_filter($flow($index), function ($label) {
                        return strpos($label, ':inject') !== false || strpos($label, ':quoted') !== false;
                    }, ARRAY_FILTER_USE_KEY);
                }
                $this->sink('VULN-SQL-INJECTION', $last, $line, 'Request data becomes part of an SQL query', true);
            } elseif ($name === 'delete' && strpos($owner, 'filesystem') !== false) {
                $this->sink('VULN-FILE-DELETE', $flow(0), $line, 'Request data chooses which file is deleted', false);
            }
            return;
        }
        if ($name === 'mysqli_query' || $name === 'mysql_query') {
            $this->sink('VULN-SQL-INJECTION', $flow($name === 'mysqli_query' ? 1 : 0), $line, 'Request data becomes part of an SQL query', true);
        } elseif (isset(self::READS[$name])) {
            $literal = $this->firstLiteral($args[0][0], $args[0][1]);
            $mode = $name === 'fopen' && isset($args[1]) ? $this->firstLiteral($args[1][0], $args[1][1]) : 'r';
            if (preg_match('#^(?:https?|ftp|php):#i', $literal)) {
                return;
            }
            if (preg_match('/^[waxc]/', $mode)) {
                $this->sink('VULN-FILE-WRITE', $flow(0), $line, 'Request data chooses which file is written', false);
            } else {
                $this->sink('VULN-FILE-READ', $flow(0), $line, 'Request data chooses which file is read', false);
            }
        } elseif ($name === 'file_put_contents') {
            $this->sink('VULN-FILE-WRITE', $flow(0), $line, 'Request data chooses which file is written', false);
        } elseif (isset(self::DELETES[$name])) {
            $this->sink('VULN-FILE-DELETE', $flow(0), $line, 'Request data chooses which file is deleted', false);
        } elseif ($name === 'move_uploaded_file' || ($name === 'copy' && strpos($this->source($args[0][0], $args[0][1]), 'tmp_name') !== false)) {
            // sanitize_file_name() and basename() keep the extension, so they do not make an upload safe.
            $target = $flow(1);
            foreach ($target as $label => $true) {
                $target[str_replace(':name', ':raw', $label)] = true;
            }
            $this->sink('VULN-FILE-UPLOAD', $target, $line, 'An uploaded file keeps the name chosen by the visitor', false);
        } elseif (isset(self::OPTIONS[$name], $args[self::OPTIONS[$name]])) {
            [$s, $e] = $args[self::OPTIONS[$name]];
            // 'myplugin_' . $name can only reach the plugin's own options.
            if ($this->firstLiteral($s, $this->text($s) === '"' ? $s + 1 : $s) === '' && ($this->t[$s][0] !== T_STRING || $this->text($s + 1) !== '.')) {
                $target = [];
                foreach ($this->flow($s, $e) as $label => $true) {
                    $target[str_replace([':name', ':escaped', ':slashed'], ':raw', $label)] = true;
                }
                $this->sink('VULN-OPTION-CHANGE', $target, $line, 'Request data chooses which site option is changed', false);
            }
        }
    }

    /** Records a problem when the flow holds request data, and a pending one when it holds a function argument. */
    private function sink(string $rule, array $flow, int $line, string $title, bool $sql): void
    {
        $me = &$this->scopes[$this->scope['id']];
        $entry = ['rule' => $rule, 'path' => $this->path, 'line' => $line, 'title' => $title, 'evidence' => trim((string) ($this->lines[$line - 1] ?? ''))];
        foreach ($flow as $label => $true) {
            [$origin, $state] = explode(':', $label, 2);
            if ($state === 'name' || $state === 'files') {
                continue;
            }
            if ($origin === 'S') {
                $me['found'][$rule . $line] = $entry + ['via' => null];
            } else {
                // "quoted" data is only dangerous when the caller passes it without slashes.
                $me['paramSinks'][$origin][$rule . $this->path . $line] = $entry + ['needsRaw' => $sql && $state === 'quoted'];
            }
        }
    }

    // ---- Following values ----

    /** @return array<string,bool> labels such as "S:raw" (request data) or "0:raw" (first argument) */
    private function flow(int $s, int $e): array
    {
        if ($s > $e) {
            return [];
        }
        // cond ? a : b only yields a or b, and a comparison only yields true or false.
        $question = null;
        $compare = false;
        $depth = 0;
        for ($k = $s; $k <= $e; $k++) {
            [$id, $text] = $this->t[$k];
            if ($text === '(' || $text === '[' || $text === '{' || $id === T_CURLY_OPEN) {
                $depth++;
            } elseif ($id === 0 && ($text === ')' || $text === ']' || $text === '}')) {
                $depth--;
            } elseif ($depth === 0) {
                if ($id === T_COALESCE) {
                    return $this->flow($s, $k - 1) + $this->flow($k + 1, $e);
                }
                if ($id === 0 && $text === '?') {
                    $question = $k;
                    break;
                }
                if (in_array($id, [T_IS_EQUAL, T_IS_NOT_EQUAL, T_IS_IDENTICAL, T_IS_NOT_IDENTICAL, T_IS_SMALLER_OR_EQUAL, T_IS_GREATER_OR_EQUAL, T_BOOLEAN_AND, T_BOOLEAN_OR, T_LOGICAL_AND, T_LOGICAL_OR, T_INSTANCEOF], true)
                    || ($id === 0 && in_array($text, ['<', '>', '!', '+', '-', '*', '/', '%'], true))) {
                    $compare = true;
                }
            }
        }
        if ($question !== null) {
            if ($this->text($question + 1) === ':') {
                return $this->flow($s, $question - 1) + $this->flow($question + 2, $e);
            }
            for ($k = $question + 1, $depth = 0, $nested = 0; $k <= $e; $k++) {
                $text = $this->t[$k][0] === 0 ? $this->t[$k][1] : '';
                if ($text === '(' || $text === '[') {
                    $depth++;
                } elseif ($text === ')' || $text === ']') {
                    $depth--;
                } elseif ($depth === 0 && $text === '?') {
                    $nested++;
                } elseif ($depth === 0 && $text === ':' && $nested-- === 0) {
                    return $this->flow($question + 1, $k - 1) + $this->flow($k + 1, $e);
                }
            }
            return [];
        }
        if ($compare) {
            return [];
        }

        $text = '';
        $pieces = [];
        for ($k = $s; $k <= $e; $k++) {
            [$id, $token] = $this->t[$k];
            if ($id === T_CONSTANT_ENCAPSED_STRING) {
                if (strpos($token, 'php://input') !== false) {
                    $pieces[] = [['S:raw' => true], $text];
                }
                $text .= $this->unquote($token);
            } elseif ($id === T_ENCAPSED_AND_WHITESPACE) {
                $text .= $token;
            } elseif (in_array($id, [T_INT_CAST, T_DOUBLE_CAST, T_BOOL_CAST], true)) {
                $k = $this->termEnd($k + 1);
            } elseif ($id === T_ISSET || $id === T_EMPTY) {
                $k = $this->closeOf($k + 1);
            } elseif ($id === T_FUNCTION || $id === T_FN) {
                break;
            } elseif ($token === '(' || $token === '[') {
                $close = $this->closeOf($k);
                $inner = [];
                foreach ($this->split($k, $close) as [$is, $ie]) {
                    for ($arrow = $is, $depth = 0; $arrow <= $ie; $arrow++) {
                        $depth += in_array($this->text($arrow), ['(', '['], true) ? 1 : (in_array($this->text($arrow), [')', ']'], true) ? -1 : 0);
                        if ($depth === 0 && $this->t[$arrow][0] === T_DOUBLE_ARROW) {
                            $is = $arrow + 1;
                            break;
                        }
                    }
                    $inner += $this->flow($is, $ie);
                }
                $pieces[] = [$inner, $text];
                $k = $close;
            } elseif ($id === T_VARIABLE) {
                [$flow, $k] = $this->variable($k, $e);
                $pieces[] = [$flow, $text];
            } elseif ($id === T_STRING || $this->callName($k) !== null) {
                $name = $this->callName($k);
                if ($name !== null) {
                    $pieces[] = [$this->callFlow($k, $name), $text];
                    $k = $this->closeOf($k + 1);
                } elseif (!$this->isMember($k - 1) && isset($this->consts[$token])) {
                    $pieces[] = [$this->consts[$token], $text];
                }
            }
        }
        $sql = (bool) preg_match(self::SQL_WORDS, $text) || strpos($text, "'") !== false;
        $out = [];
        foreach ($pieces as [$flow, $before]) {
            $out += $sql ? self::inQuery($flow, $before) : $flow;
        }
        return $out;
    }

    /** Decides whether a value is safe at its place in a query, based on the text before it. */
    private static function inQuery(array $flow, string $before): array
    {
        $plain = (string) preg_replace('/\\\\./', '', $before);
        $quoted = substr_count($plain, "'") % 2 === 1 || substr_count($plain, '"') % 2 === 1;
        $out = [];
        foreach ($flow as $label => $true) {
            [$origin, $state] = explode(':', $label, 2);
            if (in_array($state, ['name', 'files', 'inject', 'quoted'], true)) {
                $out[$label] = true;
            } elseif (!$quoted) {
                $out[$origin . ':inject'] = true;
            } elseif ($state === 'raw') {
                $out[$origin . ($origin === 'S' ? ':inject' : ':quoted')] = true;
            }
        }
        return $out;
    }

    /** @return array{0:array<string,bool>,1:int} the flow and the last token that belongs to the variable */
    private function variable(int $k, int $e): array
    {
        $var = $this->t[$k][1];
        $start = $k;
        $keys = [];
        $bare = $var;
        if ($var === '$this' && $this->isMember($k + 1) && ($this->t[$k + 2][0] ?? 0) === T_STRING && $this->text($k + 3) !== '(') {
            $var = '$this->' . $this->t[$k + 2][1];
            $k += 2;
        }
        while ($this->text($k + 1) === '[' && $k < $e) {
            $close = $this->closeOf($k + 1);
            $keys[] = strtolower($this->unquote($this->source($k + 2, $close - 1)));
            $k = $close;
        }
        if (isset($this->scope['valid'][$this->source($start, $k)])) {
            return [[], $k];
        }
        if ($this->isMember($k + 1)) {
            $name = $this->callName($k + 2);
            if ($name === null) {
                return [[], min($e, $k + 2)];
            }
            $close = $this->closeOf($k + 3);
            $isRequest = isset($this->scope['request'][$bare]) || in_array($bare, ['$request', '$req'], true) || $var === '$this->request';
            if ($isRequest && isset(self::REST_GETTERS[$name])) {
                return [['S:raw' => true], $close];
            }
            return [$this->callFlow($k + 2, $name), $close];
        }
        if (isset($this->scope['request'][$bare])) {
            return [$keys === [] ? [] : ['S:raw' => true], $k];
        }
        if ($var === '$_FILES') {
            return [self::fileField($keys, ['S:files' => true]), $k];
        }
        if (isset(BehaviorAnalyzer::SOURCES[$var])) {
            return [['S:slashed' => true], $k];
        }
        if ($var === '$_SERVER') {
            return [preg_match('/^(?:http_(?!host)|query_string|request_uri|path_info)/', $keys[0] ?? 'http_all') ? ['S:slashed' => true] : [], $k];
        }
        $flow = $var[0] === '$' && strncmp($var, '$this->', 7) === 0 ? ($this->props[$var] ?? []) : ($this->scope['taint'][$var] ?? []);
        if (isset($flow['S:files'])) {
            $flow = self::fileField($keys, $flow);
        }
        return [$flow, $k];
    }

    /** Only the name and type of an upload come from the visitor. PHP chooses the temporary path. */
    private static function fileField(array $keys, array $unknown): array
    {
        if (in_array('name', $keys, true) || in_array('type', $keys, true)) {
            return ['S:raw' => true];
        }
        return array_intersect(['tmp_name', 'size', 'error'], $keys) !== [] ? [] : $unknown;
    }

    private function callFlow(int $k, string $name): array
    {
        $args = $this->split($k + 1, $this->closeOf($k + 1));
        $member = $this->isMember($k - 1);
        $all = function (int $from = 0) use ($args): array {
            $out = [];
            foreach (array_slice($args, $from) as [$s, $e]) {
                $out += $this->flow($s, $e);
            }
            return $out;
        };
        if (($this->t[$k - 1][0] ?? 0) === T_NEW) {
            return [];
        }
        if ($name === 'prepare' && $member) {
            return array_filter(isset($args[0]) ? $this->flow($args[0][0], $args[0][1]) : [], function ($label) {
                return !strpos($label, ':name');
            }, ARRAY_FILTER_USE_KEY);
        }
        if ($name === 'sprintf' || $name === 'vsprintf') {
            return $this->formatFlow($args);
        }
        if ($name === 'getallheaders' || $name === 'apache_request_headers') {
            return ['S:raw' => true];
        }
        if ($name === 'filter_input' || $name === 'filter_var') {
            $source = $this->source($k + 2, $this->closeOf($k + 1) - 1);
            if (preg_match('/FILTER_(?:VALIDATE_(?!REGEXP|URL|EMAIL)|SANITIZE_NUMBER)/', $source)) {
                return [];
            }
            return $name === 'filter_input' ? ['S:raw' => true] : $all();
        }
        if ($name === 'array_map' && isset($args[1])) {
            $callback = strtolower($this->firstLiteral($args[0][0], $args[0][1]));
            if ($callback === '') {
                return preg_match('/intval|absint|\(int\)|prepare|esc_sql/i', $this->source($args[0][0], $args[0][1])) ? [] : $all(1);
            }
            return $this->convert($callback, $all(1), '');
        }
        if ($name === 'apply_filters') {
            return isset($args[1]) ? $this->flow($args[1][0], $args[1][1]) : [];
        }
        $owner = $member ? strtolower((string) $this->text($k - 2)) : '';
        $class = in_array($owner, ['$this', 'self', 'static'], true) ? $this->class : ltrim((string) strrchr('\\' . $owner, '\\'), '\\');
        if (isset($this->helpers[$class . '::' . $name]) || (!$member && isset($this->helpers['::' . $name]))) {
            return $this->helpers[$member ? $class . '::' . $name : '::' . $name];
        }
        return $this->convert($name, $all(), $class);
    }

    /** What a function does to the data passed through it. Unknown functions are assumed to return something new. */
    private function convert(string $name, array $flow, string $class): array
    {
        if ($flow === []) {
            return [];
        }
        $to = null;
        if (isset(self::ESCAPES[$name])) {
            $to = 'escaped';
        } elseif (isset(self::UNSLASH[$name])) {
            $to = 'raw';
        } elseif (isset(self::NAMES_ONLY[$name])) {
            $to = 'name';
        } elseif (!empty(self::PASS[$name]) || preg_match('/^(?:sanitize_(?:text|textarea|email|user|option|meta|post|url|mime|array|value)|wc_clean)/', $name)) {
            return $flow;
        } elseif (preg_match('/int|absint|number|float|bool|digit|sql|order|\bid\b|key|slug/', $name)) {
            return [];
        } elseif (preg_match('/sanitiz|clean|unslash/', $name . ' ' . $class)) {
            return $flow;
        } else {
            return [];
        }
        $out = [];
        foreach ($flow as $label => $true) {
            [$origin, $state] = explode(':', $label, 2);
            $out[$origin . ':' . ($state === 'inject' || $state === 'files' ? $state : ($to === 'escaped' && $state === 'name' ? 'name' : $to))] = true;
        }
        return $out;
    }

    private function formatFlow(array $args): array
    {
        $format = isset($args[0]) ? $this->literal($args[0][0], $args[0][1]) : '';
        $out = isset($args[0]) ? $this->flow($args[0][0], $args[0][1]) : [];
        if (!preg_match_all('/%(?:%|(?:(\d+)\$)?[-+0]?\d*(?:\.\d+)?([a-zA-Z]))/', $format, $m, PREG_OFFSET_CAPTURE | PREG_SET_ORDER)) {
            $all = $out;
            foreach (array_slice($args, 1) as [$s, $e]) {
                $all += $this->flow($s, $e);
            }
            return $all;
        }
        $sql = preg_match(self::SQL_WORDS, $format) || strpos($format, "'") !== false;
        $next = 1;
        foreach ($m as $spec) {
            if ($spec[0][0] === '%%') {
                continue;
            }
            $index = isset($spec[1]) && $spec[1][0] !== '' ? (int) $spec[1][0] : $next++;
            if (!isset($args[$index]) || $spec[2][0] !== 's') {
                continue;
            }
            $flow = $this->flow($args[$index][0], $args[$index][1]);
            $out += $sql ? self::inQuery($flow, substr($format, 0, $spec[0][1])) : $flow;
        }
        return $out;
    }

    // ---- Entry points ----

    private function hook(array $args): void
    {
        if (!isset($args[1])) {
            return;
        }
        $hook = strtolower($this->firstLiteral($args[0][0], $args[0][1]));
        if (strpos($hook, 'wp_ajax_nopriv_') === 0 || strpos($hook, 'admin_post_nopriv_') === 0 || strpos($hook, 'wc_ajax_') === 0) {
            $who = 'anyone';
        } elseif (strpos($hook, 'wp_ajax_') === 0 || strpos($hook, 'admin_post_') === 0) {
            $who = 'user';
        } elseif (in_array($hook, self::PUBLIC_HOOKS, true)) {
            $who = 'page';
        } else {
            return;
        }
        $this->hooks[] = [$who, $this->callback($args[1][0], $args[1][1])];
    }

    /** @return array{0:string,1:string,2:?string} function name, class, and the scope of an inline function */
    private function callback(int $s, int $e): array
    {
        $literals = [];
        $class = '';
        for ($k = $s; $k <= $e; $k++) {
            [$id, $text] = $this->t[$k];
            if ($id === T_FUNCTION) {
                return ['', '', $this->path . '#' . $k];
            }
            if ($id === T_CONSTANT_ENCAPSED_STRING) {
                $literals[] = strtolower($this->unquote($text));
            } elseif ($text === '$this' || $id === T_CLASS_C || strtolower($text) === 'self' || strtolower($text) === 'static') {
                $class = $this->class;
            } elseif (($this->t[$k + 1][0] ?? 0) === T_DOUBLE_COLON && $class === '') {
                $class = strtolower(ltrim((string) strrchr('\\' . $text, '\\'), '\\'));
            } elseif ($id === T_VARIABLE && $class === '') {
                $class = '?';
            }
        }
        $name = (string) end($literals);
        if (count($literals) > 1 && $class === '') {
            $class = ltrim((string) strrchr('\\' . $literals[0], '\\'), '\\');
        }
        if (strpos($name, '::') !== false) {
            [$first, $name] = explode('::', $name, 2);
            $class = $first !== '' ? ltrim((string) strrchr('\\' . $first, '\\'), '\\') : $class;
        }
        return [$name, $class, null];
    }

    private function route(int $open, int $close, int $line): void
    {
        for ($k = $open + 1; $k < $close; $k++) {
            if ($this->t[$k][0] !== T_CONSTANT_ENCAPSED_STRING || $this->unquote($this->t[$k][1]) !== 'callback' || ($this->t[$k + 1][0] ?? 0) !== T_DOUBLE_ARROW) {
                continue;
            }
            // Read the other settings of the same endpoint.
            for ($start = $k, $depth = 0; $start > $open; $start--) {
                $text = $this->text($start);
                if ($text === ')' || $text === ']') {
                    $depth++;
                } elseif (($text === '(' || $text === '[') && $depth-- === 0) {
                    break;
                }
            }
            $permission = null;
            $methods = '';
            $callback = null;
            foreach ($this->split($start, $this->closeOf($start)) as [$s, $e]) {
                if (($this->t[$s + 1][0] ?? 0) !== T_DOUBLE_ARROW) {
                    continue;
                }
                $key = $this->unquote($this->t[$s][1]);
                if ($key === 'permission_callback') {
                    $permission = $this->source($s + 2, $e);
                } elseif ($key === 'methods') {
                    $methods = $this->source($s + 2, $e);
                } elseif ($key === 'callback') {
                    $callback = $this->callback($s + 2, $e);
                }
            }
            $writes = (bool) preg_match('/POST|PUT|PATCH|DELETE|EDITABLE|CREATABLE|DELETABLE|ALLMETHODS/i', $methods);
            $isOpen = $permission === null || stripos($permission, '__return_true') !== false;
            if ($callback !== null) {
                $this->hooks[] = [$isOpen ? 'anyone' : 'checked', $callback];
            }
            if ($permission === null) {
                $this->routes[] = ['rule' => 'VULN-REST-NO-PERMISSION', 'path' => $this->path, 'line' => $line, 'severity' => $writes ? 'medium' : 'low', 'evidence' => trim((string) ($this->lines[$line - 1] ?? ''))];
            }
        }
    }

    // ---- Putting one plugin or theme together ----

    private function returnHelpers(): void
    {
        foreach ($this->scopes as $scope) {
            $labels = array_filter($scope['returns'], function ($label) {
                return strncmp($label, 'S:', 2) === 0 && $label !== 'S:files';
            }, ARRAY_FILTER_USE_KEY);
            if ($scope['name'] !== '' && $labels !== [] && !in_array($scope['name'], ['__construct', '__get', '__call', '__callstatic', '__invoke', '__tostring'], true)) {
                $key = $scope['class'] . '::' . $scope['name'];
                $this->helpers[$key] = ($this->helpers[$key] ?? []) + $labels;
            }
        }
    }

    /** @return string[] scopes that a call may run. A method on an unknown object only counts when its name is rare. */
    private function resolve(string $name, string $class): array
    {
        $candidates = $this->byName[$name] ?? [];
        if ($class === '?') {
            return count($candidates) <= self::MAX_SAME_NAME && $name !== '__construct' ? array_keys($candidates) : [];
        }
        $exact = array_keys($candidates, $class, true);
        if ($exact === [] && $class !== '' && $name !== '__construct') {
            // The method may be inherited, or the class name may be an alias.
            return count($candidates) <= self::MAX_SAME_NAME ? array_keys($candidates) : [];
        }
        return $exact;
    }

    /** Carries request data into called functions, a few levels deep. */
    private function link(): void
    {
        foreach ($this->scopes as $id => $scope) {
            foreach ($scope['calls'] as [$name, $class]) {
                foreach ($this->resolve($name, $class) as $target) {
                    $this->callers[$target][$id] = true;
                }
            }
        }
        for ($round = 0; $round < self::MAX_ROUNDS; $round++) {
            $changed = false;
            foreach ($this->scopes as $id => $scope) {
                foreach ($scope['passes'] as [$name, $class, $flows, $line]) {
                    foreach ($this->resolve($name, $class) as $target) {
                        foreach ($flows as $index => $flow) {
                            foreach ($this->scopes[$target]['paramSinks'][$index] ?? [] as $key => $entry) {
                                $changed = $this->carry($id, $flow, $key, $entry, $line) || $changed;
                            }
                        }
                    }
                }
            }
            if (!$changed) {
                break;
            }
        }
    }

    private function carry(string $id, array $flow, string $key, array $entry, int $line): bool
    {
        $changed = false;
        foreach ($flow as $label => $true) {
            [$origin, $state] = explode(':', $label, 2);
            if ($state === 'name' || $state === 'files' || ($entry['needsRaw'] && $state !== 'raw')) {
                continue;
            }
            if ($origin === 'S') {
                $found = $entry;
                unset($found['needsRaw']);
                $found['via'] = $this->scopes[$id]['path'] . ':' . $line;
                if (!isset($this->scopes[$id]['found'][$key])) {
                    $this->scopes[$id]['found'][$key] = $found;
                    $changed = true;
                }
            } elseif (!isset($this->scopes[$id]['paramSinks'][$origin][$key])) {
                $this->scopes[$id]['paramSinks'][$origin][$key] = $entry;
                $changed = true;
            }
        }
        return $changed;
    }

    /** True when the function, or a function it calls directly, checks what the user may do. */
    private function guarded(string $id, int $depth = 0): bool
    {
        if (isset($this->guards[$id])) {
            return $this->guards[$id];
        }
        $scope = $this->scopes[$id];
        if ($scope['capability']) {
            return $this->guards[$id] = true;
        }
        foreach ($depth < 2 ? $scope['calls'] : [] as [$name, $class]) {
            if (preg_match('/can|perm|capab|auth|access|allow|verif|secur|check|guard|admin|valid/', $name)) {
                foreach ($this->resolve($name, $class) as $target) {
                    if ($target !== $id && $this->guarded($target, $depth + 1)) {
                        return $this->guards[$id] = true;
                    }
                }
            }
        }
        if ($depth === 0) {
            $this->guards[$id] = false;
        }
        return false;
    }

    private function conclude(): void
    {
        $entry = [];
        foreach ($this->hooks as [$who, $callback]) {
            foreach ($callback[2] !== null ? [$callback[2]] : $this->resolve($callback[0], $callback[1]) as $id) {
                $entry[$id][$who] = true;
            }
        }
        $best = [];
        foreach ($this->scopes as $id => $scope) {
            foreach ($scope['found'] as $found) {
                if ($found['rule'] === 'VULN-FILE-UPLOAD' && strpos($found['title'], 'keeps the name') !== false && $this->checksType($id)) {
                    continue;
                }
                [$who, $nonce] = $this->reach($id, $entry);
                $severity = ['anyone' => 'high', 'user' => 'high', 'page' => 'medium', 'unknown' => 'medium', 'admin' => 'low'][$who];
                $key = $found['rule'] . '|' . $found['path'] . '|' . $found['line'];
                if (!isset($best[$key]) || Finding::SEVERITIES[$severity] > Finding::SEVERITIES[$best[$key][0]]) {
                    $best[$key] = [$severity, $found, $who, $nonce];
                }
            }
        }
        foreach ($best as [$severity, $found, $who, $nonce]) {
            $why = ['anyone' => 'A visitor can reach this without logging in.', 'user' => 'Any logged-in user can reach this, including subscribers, and no capability check was found.',
                'page' => 'This runs on normal page loads, and no capability check was found.', 'unknown' => 'No capability check was found, but it is unclear who can reach this.',
                'admin' => 'It appears to be limited to users with extra rights.'][$who];
            $why .= $nonce && $who !== 'admin' ? ' Only a nonce is checked, which does not prove permission.' : '';
            $why .= $found['via'] !== null ? ' The data comes from ' . $found['via'] . '.' : '';
            $this->add($found['rule'], $severity, $found['title'], $found['path'], $found['line'], $found['evidence'], $why);
        }
        $this->missingChecks($entry, $best);
        foreach ($this->routes as $route) {
            $this->add($route['rule'], $route['severity'], 'REST route has no permission check', $route['path'], $route['line'], $route['evidence'], 'WordPress treats a route without permission_callback as public.');
        }
    }

    private function checksType(string $id, int $depth = 0): bool
    {
        if ($this->scopes[$id]['typeCheck']) {
            return true;
        }
        foreach ($depth < 2 ? $this->scopes[$id]['calls'] : [] as [$name, $class]) {
            foreach ($this->resolve($name, $class) as $target) {
                if ($this->checksType($target, $depth + 1)) {
                    return true;
                }
            }
        }
        return false;
    }

    /** @return array{0:string,1:bool} the least privileged visitor who gets here, and whether a nonce is checked */
    private function reach(string $id, array $entry): array
    {
        $order = ['anyone' => 4, 'user' => 3, 'page' => 2, 'unknown' => 1, 'admin' => 0];
        $found = ['admin', false];
        $seen = [$id => true];
        $queue = [[$id, false, 0]];
        while ($queue !== []) {
            [$at, $nonce, $depth] = array_shift($queue);
            if ($this->guarded($at)) {
                continue;
            }
            $nonce = $nonce || $this->scopes[$at]['nonce'];
            $callers = $this->callers[$at] ?? [];
            $who = array_keys($entry[$at] ?? []);
            if ($who === [] && ($callers === [] || $depth >= self::MAX_DEPTH)) {
                $who = ['unknown'];
            }
            foreach ($who as $kind) {
                $kind = $kind === 'checked' ? 'admin' : $kind;
                if ($order[$kind] > $order[$found[0]]) {
                    $found = [$kind, $nonce];
                }
            }
            if ($depth < self::MAX_DEPTH) {
                foreach (array_keys($callers) as $caller) {
                    if (!isset($seen[$caller])) {
                        $seen[$caller] = true;
                        $queue[] = [$caller, $nonce, $depth + 1];
                    }
                }
            }
        }
        return $found;
    }

    /** AJAX actions and REST routes that change settings, users, or posts without asking who is calling. */
    private function missingChecks(array $entry, array $known): void
    {
        foreach ($entry as $id => $kinds) {
            $public = isset($kinds['anyone']);
            if ((!$public && !isset($kinds['user'])) || !isset($this->scopes[$id])) {
                continue;
            }
            $action = $this->adminAction((string) $id, 0);
            if ($action === null) {
                continue;
            }
            [$name, $line, $path, $nonce, $evidence] = $action;
            if (isset($known['VULN-OPTION-CHANGE|' . $path . '|' . $line])) {
                continue;
            }
            // Many public endpoints are protected by a token this analysis cannot recognize.
            $severity = $nonce ? 'low' : 'medium';
            $this->add('VULN-MISSING-PERMISSION', $severity, ($public ? 'Public request' : 'Request from any logged-in user') . " reaches {$name}() without a permission check", $path, $line, $evidence,
                $nonce ? 'Only a nonce is checked. It stops forged requests but does not prove permission.' : 'Neither a capability nor a nonce check was found on the way here.');
        }
    }

    /** @return array{0:string,1:int,2:string,3:bool,4:string}|null */
    private function adminAction(string $id, int $depth, bool $nonce = false): ?array
    {
        if ($this->guarded($id)) {
            return null;
        }
        $scope = $this->scopes[$id];
        $nonce = $nonce || $scope['nonce'];
        foreach ($scope['admin'] as $name => [$line, $evidence]) {
            return [$name, $line, $scope['path'], $nonce, $evidence];
        }
        foreach ($depth < 2 ? $scope['calls'] : [] as [$name, $class]) {
            foreach ($class === '?' ? [] : $this->resolve($name, $class) as $target) {
                $action = $target === $id ? null : $this->adminAction($target, $depth + 1, $nonce);
                if ($action !== null) {
                    return $action;
                }
            }
        }
        return null;
    }

    private function add(string $rule, string $severity, string $title, string $path, int $line, ?string $evidence, string $why): void
    {
        $this->report->add(new Finding($rule, $severity, Finding::AUDIT, $title, $path, $line, $evidence, $why));
    }

    // ---- Tokens ----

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

    private function isMember(int $i): bool
    {
        $id = $this->t[$i][0] ?? 0;
        return $id === T_OBJECT_OPERATOR || $id === T_DOUBLE_COLON || (defined('T_NULLSAFE_OBJECT_OPERATOR') && $id === T_NULLSAFE_OBJECT_OPERATOR);
    }

    /** The lowercase name when this token is a function, method, or constructor call. */
    private function callName(int $i): ?string
    {
        $token = $this->t[$i] ?? null;
        if ($token === null || $this->text($i + 1) !== '(' || $token[0] === 0) {
            return null;
        }
        if ($token[0] === T_STRING || (defined('T_NAME_QUALIFIED') && in_array($token[0], [T_NAME_QUALIFIED, T_NAME_FULLY_QUALIFIED], true))
            || ($this->isMember($i - 1) && preg_match('/^[a-z_]\w*$/i', $token[1]))) {
            return strtolower(ltrim((string) strrchr('\\' . $token[1], '\\'), '\\'));
        }
        return null;
    }

    private function closeOf(int $open): int
    {
        $o = $this->text($open);
        if ($o !== '(' && $o !== '[') {
            return $open;
        }
        $c = $o === '(' ? ')' : ']';
        for ($k = $open, $depth = 0; $k < $this->n; $k++) {
            $text = $this->t[$k][0] === 0 ? $this->t[$k][1] : null;
            if ($text === $o) {
                $depth++;
            } elseif ($text === $c && --$depth === 0) {
                return $k;
            }
        }
        return $this->n - 1;
    }

    private function bodyStart(int $i): int
    {
        for ($depth = 0; $i < $this->n; $i++) {
            $text = $this->t[$i][0] === 0 ? $this->t[$i][1] : null;
            $depth += $text === '(' ? 1 : ($text === ')' ? -1 : 0);
            if ($depth === 0 && ($text === '{' || $text === ';')) {
                return $i;
            }
        }
        return $this->n;
    }

    private function statementEnd(int $start): int
    {
        for ($k = $start, $depth = 0; $k < $this->n; $k++) {
            [$id, $text] = $this->t[$k];
            if ($id === T_CURLY_OPEN || $id === T_DOLLAR_OPEN_CURLY_BRACES) {
                $depth++;
            } elseif ($id === 0) {
                if ($text === '(' || $text === '[' || $text === '{') {
                    $depth++;
                } elseif (($text === ')' || $text === ']' || $text === '}') && --$depth < 0) {
                    return $k - 1;
                } elseif (($text === ';' || $text === ',') && $depth === 0) {
                    return $k - 1;
                }
            } elseif ($id === T_CLOSE_TAG && $depth === 0) {
                return $k - 1;
            }
        }
        return $this->n - 1;
    }

    /** Last token of the value after a cast. */
    private function termEnd(int $k): int
    {
        while ($this->text($k) === '@') {
            $k++;
        }
        if ($this->text($k) === '(') {
            return $this->closeOf($k);
        }
        while (true) {
            $next = $this->text($k + 1);
            if ($next === '[' || $next === '(') {
                $k = $this->closeOf($k + 1);
            } elseif ($this->isMember($k + 1)) {
                $k += 2;
            } else {
                return $k;
            }
        }
    }

    /** @return array<int,array{0:int,1:int}> */
    private function split(int $open, int $close): array
    {
        $args = [];
        $start = $open + 1;
        for ($k = $start, $depth = 0; $k <= $close; $k++) {
            [$id, $text] = $this->t[$k] ?? [0, ')'];
            if ($id === T_CURLY_OPEN || $id === T_DOLLAR_OPEN_CURLY_BRACES) {
                $depth++;
            } elseif ($id === 0) {
                if ($k === $close || ($text === ',' && $depth === 0)) {
                    if ($k > $start) {
                        $args[] = [$start, $k - 1];
                    }
                    $start = $k + 1;
                } elseif ($text === '(' || $text === '[' || $text === '{') {
                    $depth++;
                } elseif ($text === ')' || $text === ']' || $text === '}') {
                    $depth--;
                }
            }
        }
        return $args;
    }

    private function firstLiteral(int $s, int $e): string
    {
        for ($k = $s; $k <= $e; $k++) {
            if ($this->t[$k][0] === T_CONSTANT_ENCAPSED_STRING) {
                return $this->unquote($this->t[$k][1]);
            }
            if ($this->t[$k][0] === T_ENCAPSED_AND_WHITESPACE) {
                return $this->t[$k][1];
            }
        }
        return '';
    }

    private function literal(int $s, int $e): string
    {
        $out = '';
        for ($k = $s; $k <= $e; $k++) {
            $out .= $this->t[$k][0] === T_CONSTANT_ENCAPSED_STRING ? $this->unquote($this->t[$k][1]) : ($this->t[$k][0] === T_ENCAPSED_AND_WHITESPACE ? $this->t[$k][1] : '');
        }
        return $out;
    }

    private function source(int $s, int $e): string
    {
        $out = '';
        for ($k = $s; $k <= $e && $k < $this->n; $k++) {
            $out .= $this->t[$k][1];
        }
        return $out;
    }

    private function unquote(string $literal): string
    {
        return strlen($literal) > 1 && ($literal[0] === '"' || $literal[0] === "'") ? substr($literal, 1, -1) : $literal;
    }
}
