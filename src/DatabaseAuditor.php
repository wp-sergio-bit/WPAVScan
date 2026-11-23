<?php

namespace WPTriage;

/** Reads tables directly, so filters planted in PHP cannot hide accounts or settings. */
final class DatabaseAuditor
{
    const PRIVILEGED = ['manage_options', 'install_plugins', 'activate_plugins', 'edit_plugins', 'update_plugins', 'delete_plugins', 'install_themes', 'edit_themes', 'edit_files', 'create_users', 'edit_users', 'promote_users', 'delete_users', 'unfiltered_upload', 'update_core'];
    const DEFAULT_LOW_ROLES = ['subscriber', 'contributor', 'author', 'editor'];
    const BATCH = 500;
    const MAX_ROWS = 20000;

    private $db;
    private $site;
    private $indicators;
    private $report;
    private $recentDays;
    private $now;
    private $prefix;
    private $progress;

    public function __construct(Database $db, Site $site, Indicators $indicators, Report $report, int $recentDays = 30, ?int $now = null, ?Progress $progress = null)
    {
        $this->progress = $progress ?? Progress::off();
        if (!preg_match('/^[A-Za-z0-9_]+$/', $site->tablePrefix)) {
            throw new \RuntimeException('Unsafe table prefix in wp-config.php.');
        }
        $this->db = $db;
        $this->site = $site;
        $this->indicators = $indicators;
        $this->report = $report;
        $this->recentDays = $recentDays;
        $this->now = $now ?? time();
        $this->prefix = $site->tablePrefix;
    }

    public function audit(): void
    {
        foreach (['options', 'users', 'usermeta', 'posts'] as $table) {
            if (!$this->db->tableExists($this->prefix . $table)) {
                $this->report->gap("Database table {$this->prefix}{$table} was not found, so its checks did not run.");
            }
        }
        $has = function (string $t) {
            return $this->db->tableExists($this->prefix . $t);
        };
        $roles = [];
        if ($has('options')) {
            $this->progress->update(null, null, 'roles and settings', true);
            $roles = $this->roles();
            $this->settings($roles);
            $this->activePlugins();
            $this->progress->update(null, null, 'cron', true);
            $this->cron();
            $this->progress->update(null, null, 'options', true);
            $this->options();
        }
        if ($has('users') && $has('usermeta')) {
            $this->progress->update(null, null, 'users', true);
            $this->users($roles);
        }
        if ($has('posts')) {
            $this->progress->update(null, null, 'posts', true);
            $this->posts();
        }
        if ($has('snippets')) {
            $this->progress->update(null, null, 'snippets', true);
            $this->snippets();
        }
        if (!empty($this->site->config['MULTISITE']) || $has('blogs')) {
            $this->report->gap('Multisite detected. Version 0.1 audits only the main site tables.');
        }
        $this->report->stats['database'] = 'scanned';
    }

    private function option(string $name): ?string
    {
        $rows = $this->db->select("SELECT option_value FROM {$this->prefix}options WHERE option_name = ? LIMIT 1", [$name]);
        return $rows === [] ? null : (string) $rows[0]['option_value'];
    }

    private static function unserializeSafe(?string $value)
    {
        if ($value === null || $value === '') {
            return null;
        }
        $data = @unserialize($value, ['allowed_classes' => false]);
        return $data === false && $value !== 'b:0;' ? null : $data;
    }

    private function roles(): array
    {
        $table = $this->prefix . 'options';
        $name = $this->prefix . 'user_roles';
        $roles = self::unserializeSafe($this->option($name));
        if (!is_array($roles)) {
            $this->report->gap('The user roles option could not be read, so role permissions were not checked.');
            return [];
        }
        foreach ($roles as $slug => $role) {
            if ($slug === 'administrator' || !is_array($role) || !is_array($role['capabilities'] ?? null)) {
                continue;
            }
            $bad = [];
            foreach (self::PRIVILEGED as $cap) {
                if (!empty($role['capabilities'][$cap])) {
                    $bad[] = $cap;
                }
            }
            if ($bad === []) {
                continue;
            }
            $default = in_array($slug, self::DEFAULT_LOW_ROLES, true);
            $this->report->add(new Finding($default ? 'DB-ROLE-ESCALATED' : 'DB-ROLE-PRIVILEGED', $default ? 'critical' : 'medium', 'database',
                $default ? "Default role {$slug} has admin-level capabilities" : "Custom role {$slug} has admin-level capabilities",
                "db:{$table}/{$name}", null, implode(', ', $bad),
                $default ? 'This can let a low-privilege signup take over the site.' : 'Confirm that a trusted plugin created this role.'));
        }
        return $roles;
    }

    private function isPrivilegedRole(string $slug, array $roles): bool
    {
        if ($slug === 'administrator') {
            return true;
        }
        foreach (self::PRIVILEGED as $cap) {
            if (!empty($roles[$slug]['capabilities'][$cap])) {
                return true;
            }
        }
        return false;
    }

    private function settings(array $roles): void
    {
        $table = $this->prefix . 'options';
        $default = $this->option('default_role');
        if ($default !== null && $this->isPrivilegedRole($default, $roles)) {
            $open = $this->option('users_can_register') === '1';
            $this->report->add(new Finding('DB-DEFAULT-ROLE', $open ? 'critical' : 'high', 'database', 'New users receive a privileged role',
                "db:{$table}/default_role", null, $default . ($open ? ', open registration' : ''),
                'New accounts should normally be subscribers.'));
        }
        $siteurl = (string) $this->option('siteurl');
        $home = (string) $this->option('home');
        foreach (['siteurl' => $siteurl, 'home' => $home] as $name => $value) {
            if ($value !== '' && !preg_match('#^https?://[^\s<>"\']+$#i', $value)) {
                $this->report->add(new Finding('DB-URL-INVALID', 'high', 'database', "The {$name} option is not a plain URL", "db:{$table}/{$name}", null, $value,
                    'Injected markup in this option runs on many pages.'));
            }
        }
        $a = preg_replace('/^www\./i', '', (string) parse_url($siteurl, PHP_URL_HOST));
        $b = preg_replace('/^www\./i', '', (string) parse_url($home, PHP_URL_HOST));
        if ($a !== '' && $b !== '' && strcasecmp($a, $b) !== 0) {
            $this->report->add(new Finding('DB-URL-MISMATCH', 'medium', 'database', 'siteurl and home use different hosts', "db:{$table}/siteurl", null, "{$a} vs {$b}",
                'Attackers change these to redirect visitors, though some setups differ on purpose.'));
        }
    }

    private function activePlugins(): void
    {
        $table = $this->prefix . 'options';
        $active = self::unserializeSafe($this->option('active_plugins'));
        if (!is_array($active)) {
            return;
        }
        foreach ($active as $plugin) {
            if (!is_string($plugin)) {
                continue;
            }
            if (strpos($plugin, '..') !== false || $plugin[0] === '/') {
                $this->report->add(new Finding('DB-PLUGIN-TRAVERSAL', 'critical', 'database', 'Active plugin path leaves the plugins folder', "db:{$table}/active_plugins", null, $plugin,
                    'This can load an arbitrary file on every request.'));
            } elseif (!is_file($this->site->root . '/wp-content/plugins/' . $plugin)) {
                $this->report->add(new Finding('DB-PLUGIN-MISSING', 'low', 'database', 'Active plugin file does not exist', "db:{$table}/active_plugins", null, $plugin,
                    'This is often leftover data, but confirm the plugin was removed intentionally.'));
            }
        }
    }

    private function cron(): void
    {
        $table = $this->prefix . 'options';
        $cron = self::unserializeSafe($this->option('cron'));
        if (!is_array($cron)) {
            return;
        }
        foreach ($cron as $hooks) {
            if (!is_array($hooks)) {
                continue;
            }
            foreach ($hooks as $hook => $events) {
                $blob = (string) $hook . ' ' . json_encode($events, JSON_INVALID_UTF8_SUBSTITUTE);
                $hit = self::payload($blob);
                if ($hit !== null && $hit[0] === 'high') {
                    $this->report->add(new Finding('DB-CRON-PAYLOAD', 'high', 'database', 'Scheduled task contains code-like data', "db:{$table}/cron/" . Util::clean((string) $hook, 80), null, $hit[2],
                        'Cron entries are used to reinstall malware after cleanup.'));
                }
            }
        }
    }

    private function options(): void
    {
        $table = $this->prefix . 'options';
        $skip = ['cron' => 1, 'rewrite_rules' => 1, $this->prefix . 'user_roles' => 1];
        $last = 0;
        $seen = 0;
        $read = 0;
        while (true) {
            $rows = $this->db->select("SELECT option_id, option_name, option_value FROM {$table} WHERE option_id > ? ORDER BY option_id LIMIT " . self::BATCH, [$last]);
            if ($rows === []) {
                return;
            }
            foreach ($rows as $row) {
                $this->progress->update(++$read, null, 'options');
                $last = (int) $row['option_id'];
                $name = (string) $row['option_name'];
                $this->indicators->matchOption($table, $name, $this->report);
                if (isset($skip[$name]) || strpos($name, '_transient_') !== false || strpos($name, '_site_transient_') === 0) {
                    continue;
                }
                $value = (string) $row['option_value'];
                $this->indicators->matchContent("db:{$table}/{$name}", $value, $this->report);
                $hit = self::payload($value);
                if ($hit !== null) {
                    $this->report->add(new Finding('DB-OPTION-PAYLOAD', $hit[0], 'database', "Option contains {$hit[1]}", "db:{$table}/" . Util::clean($name, 100), null, $hit[2],
                        'Stored payloads are missed by file-only scanners.'));
                }
                if (++$seen >= self::MAX_ROWS) {
                    $this->report->gap('Stopped reading options after ' . self::MAX_ROWS . ' rows.');
                    return;
                }
            }
        }
    }

    private function users(array $roles): void
    {
        $users = $this->prefix . 'users';
        $meta = $this->prefix . 'usermeta';
        $capKey = $this->prefix . 'capabilities';
        $levelKey = $this->prefix . 'user_level';
        $rows = $this->db->select(
            "SELECT u.ID AS id, u.user_login AS login, u.user_registered AS registered, m.meta_value AS caps
             FROM {$users} u JOIN {$meta} m ON m.user_id = u.ID WHERE m.meta_key = ? ORDER BY u.ID LIMIT " . self::MAX_ROWS,
            [$capKey]
        );
        if (count($rows) >= self::MAX_ROWS) {
            $this->report->gap('Stopped reading users after ' . self::MAX_ROWS . ' rows.');
        }
        $admins = [];
        foreach ($rows as $row) {
            $caps = self::unserializeSafe((string) $row['caps']);
            if (!is_array($caps)) {
                continue;
            }
            $privileged = false;
            foreach ($caps as $slug => $enabled) {
                if ($enabled && (in_array((string) $slug, self::PRIVILEGED, true) || $this->isPrivilegedRole((string) $slug, $roles))) {
                    $privileged = true;
                }
            }
            if (!$privileged) {
                continue;
            }
            $id = (int) $row['id'];
            $admins[$id] = true;
            $path = "db:{$users}/" . $id;
            $label = Util::clean((string) $row['login'], 60);
            $this->report->add(new Finding('DB-ADMIN-LIST', 'info', 'database', 'Account with admin-level access', $path, null, $label . ', registered ' . $row['registered'],
                'Confirm that every privileged account is expected.'));
            $time = strtotime((string) $row['registered'] . ' UTC');
            if ($time !== false && $time > $this->now - $this->recentDays * 86400) {
                $this->report->add(new Finding('DB-ADMIN-RECENT', 'medium', 'database', 'Recently created privileged account', $path, null, $label . ', registered ' . $row['registered'],
                    "Created in the last {$this->recentDays} days. Confirm who added it."));
            }
        }

        $orphans = $this->db->select(
            "SELECT m.user_id AS id, m.meta_value AS caps FROM {$meta} m LEFT JOIN {$users} u ON u.ID = m.user_id WHERE m.meta_key = ? AND u.ID IS NULL LIMIT 200",
            [$capKey]
        );
        foreach ($orphans as $row) {
            if (strpos((string) $row['caps'], 'administrator') !== false) {
                $this->report->add(new Finding('DB-ADMIN-ORPHAN', 'medium', 'database', 'Admin capabilities on a user that does not exist', "db:{$meta}/user_id=" . (int) $row['id'], null, null,
                    'This may be leftover data or a prepared account.'));
            }
        }

        $levels = $this->db->select("SELECT user_id AS id, meta_value AS level FROM {$meta} WHERE meta_key = ? AND meta_value = ? LIMIT 500", [$levelKey, '10']);
        foreach ($levels as $row) {
            if (!isset($admins[(int) $row['id']])) {
                $this->report->add(new Finding('DB-USER-LEVEL', 'high', 'database', 'User has legacy level 10 without an admin role', "db:{$users}/" . (int) $row['id'], null, null,
                    'Legacy user levels can grant admin rights through older code paths.'));
            }
        }
    }

    private function posts(): void
    {
        $table = $this->prefix . 'posts';
        $last = 0;
        $seen = 0;
        $analyzer = new BehaviorAnalyzer();
        while (true) {
            $rows = $this->db->select(
                "SELECT ID AS id, post_type AS type, post_status AS status, post_content AS content FROM {$table}
                 WHERE ID > ? AND post_type <> 'revision'
                 AND (post_type = 'wpcode' OR post_content LIKE '%<script%' OR post_content LIKE '%<iframe%' OR post_content LIKE '%base64_decode%' OR post_content LIKE '%<?php%')
                 ORDER BY ID LIMIT " . self::BATCH,
                [$last]
            );
            if ($rows === []) {
                return;
            }
            foreach ($rows as $row) {
                $this->progress->update($seen + 1, null, 'posts');
                $last = (int) $row['id'];
                $path = "db:{$table}/" . $last;
                $content = (string) $row['content'];
                if ($row['type'] === 'wpcode') {
                    $this->storedCode($path, $content, $row['status'] === 'publish', $analyzer);
                } else {
                    $this->indicators->matchContent($path, $content, $this->report);
                    $hit = self::payload($content);
                    if ($hit !== null) {
                        $this->report->add(new Finding('DB-POST-PAYLOAD', $hit[0], 'database', "Post contains {$hit[1]}", $path, null, $hit[2],
                            'Confirm that the site owner added this content.'));
                    }
                }
                if (++$seen >= self::MAX_ROWS) {
                    $this->report->gap('Stopped reading posts after ' . self::MAX_ROWS . ' candidate rows.');
                    return;
                }
            }
        }
    }

    private function snippets(): void
    {
        $table = $this->prefix . 'snippets';
        $analyzer = new BehaviorAnalyzer();
        foreach ($this->db->select("SELECT id, code, active FROM {$table} ORDER BY id LIMIT " . self::MAX_ROWS) as $row) {
            $this->storedCode("db:{$table}/" . (int) $row['id'], (string) $row['code'], (int) $row['active'] === 1, $analyzer);
        }
    }

    private function storedCode(string $path, string $code, bool $active, BehaviorAnalyzer $analyzer): void
    {
        if (trim($code) === '') {
            return;
        }
        $this->report->add(new Finding('DB-STORED-CODE', $active ? 'medium' : 'low', 'database', ($active ? 'Active' : 'Inactive') . ' code stored in the database', $path, null, $code,
            'Snippet plugins execute this code, and file scanners cannot see it.'));
        $this->indicators->matchContent($path, $code, $this->report);
        foreach ($analyzer->analyze($code) as $hit) {
            $this->report->add(new Finding($hit['rule'], $hit['severity'], 'behavior', $hit['title'], $path, $hit['line'], $hit['evidence'], $hit['why']));
        }
    }

    /** @return array{0:string,1:string,2:string}|null severity, label, evidence */
    public static function payload(string $value): ?array
    {
        $checks = [
            ['high', 'PHP code', '/<\?php/i'],
            ['high', 'an encoded eval', '/\beval\s*\(\s*(?:base64_decode|gzinflate|gzuncompress|str_rot13|atob|unescape|String\.fromCharCode)/i'],
            ['high', 'a PHP decoder call', '/\b(?:base64_decode|gzinflate|gzuncompress)\s*\(/i'],
            ['high', 'obfuscated script output', '/document\.write\s*\(\s*(?:unescape|atob|String\.fromCharCode)/i'],
            ['high', 'a hidden iframe', '/<iframe\b[^>]*(?:display\s*:\s*none|visibility\s*:\s*hidden|\b(?:width|height)\s*=\s*["\']?[01]["\']?[\s>\/])/i'],
            ['medium', 'an external script', '/<script\b[^>]*\bsrc\s*=\s*["\']?(?:https?:)?\/\//i'],
        ];
        foreach ($checks as [$severity, $label, $pattern]) {
            if (preg_match($pattern, $value, $m, PREG_OFFSET_CAPTURE)) {
                $start = max(0, $m[0][1] - 30);
                return [$severity, $label, substr($value, $start, 140)];
            }
        }
        return null;
    }
}
