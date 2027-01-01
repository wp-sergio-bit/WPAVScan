<?php

namespace WPAVScan;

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
    private $admins = [];
    private $js;

    public function __construct(Database $db, Site $site, Indicators $indicators, Report $report, int $recentDays = 30, ?int $now = null, ?Progress $progress = null)
    {
        $this->progress = $progress ?? Progress::off();
        $this->js = new JsAnalyzer();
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
        foreach (['options', 'users', 'usermeta', 'posts', 'postmeta', 'comments'] as $table) {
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
            $this->progress->update(null, null, 'account access', true);
            $this->guarded('Account access', function () use ($has) {
                $this->accountAccess($has('options'));
            });
        }
        if ($has('posts')) {
            $this->progress->update(null, null, 'posts', true);
            $this->posts();
            if ($this->hasColumn('posts', 'post_title')) {
                $this->progress->update(null, null, 'spam content', true);
                $this->spamContent($has('options'));
            } else {
                $this->report->gap('The posts table has no post_title column, so spam content was not checked.');
            }
        }
        if ($has('postmeta')) {
            $this->progress->update(null, null, 'post metadata', true);
            $this->guarded('Post metadata', function () {
                $this->postmeta();
            });
        }
        if ($has('comments')) {
            $this->progress->update(null, null, 'comments', true);
            $this->guarded('Comment', function () {
                $this->comments();
            });
        }
        if ($has('snippets')) {
            $this->progress->update(null, null, 'snippets', true);
            $this->snippets();
        }
        $this->progress->update(null, null, 'stored code', true);
        (new StoredCodeAuditor($this->db, $this->prefix, $this->report))->audit();
        if (!empty($this->site->config['MULTISITE']) || $has('blogs')) {
            $this->report->gap('Multisite detected. This version audits only the main site tables.');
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
        $this->report->siteHosts = array_values(array_unique(array_filter([ConfigAuditor::host((string) $a), ConfigAuditor::host((string) $b)])));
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
        $autoload = $this->hasColumn('options', 'autoload') ? ', autoload' : '';
        while (true) {
            $rows = $this->db->select("SELECT option_id, option_name, option_value{$autoload} FROM {$table} WHERE option_id > ? ORDER BY option_id LIMIT " . self::BATCH, [$last]);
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
                    $loaded = in_array(strtolower((string) ($row['autoload'] ?? '')), ['yes', 'on', 'auto', 'auto-on'], true);
                    $this->report->add(new Finding('DB-OPTION-PAYLOAD', $hit[0], 'database', ($loaded ? 'Autoloaded option' : 'Option') . " contains {$hit[1]}", "db:{$table}/" . Util::clean($name, 100), null, $hit[2],
                        'Stored payloads are missed by file-only scanners.' . ($loaded ? ' This option is loaded on every request.' : '')));
                }
                $this->storedScript("db:{$table}/" . Util::clean($name, 100), $value);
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

        $this->admins = $admins;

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
                    $this->storedScript($path, $content);
                }
                if (++$seen >= self::MAX_ROWS) {
                    $this->report->gap('Stopped reading posts after ' . self::MAX_ROWS . ' candidate rows.');
                    return;
                }
            }
        }
    }

    /** A partial database copy should lose one check, not the rest of the audit. */
    private function guarded(string $label, callable $check): void
    {
        try {
            $check();
        } catch (\Throwable $e) {
            $this->report->gap("{$label} checks could not run: " . Util::clean($e->getMessage(), 120));
        }
    }

    private function hasColumn(string $table, string $column): bool
    {
        try {
            $this->db->select("SELECT {$column} FROM {$this->prefix}{$table} LIMIT 1");
            return true;
        } catch (\Throwable $e) {
            return false;
        }
    }

    private function storedScript(string $path, string $value): void
    {
        if (stripos($value, '<script') === false) {
            return;
        }
        foreach ($this->js->analyze($value) as $hit) {
            $this->report->add(new Finding($hit['rule'], $hit['severity'], 'javascript', $hit['title'], $path, null, $hit['evidence'], $hit['why']));
        }
    }

    /** Application passwords and login sessions let an attacker keep access after a password reset. */
    private function accountAccess(bool $hasOptions): void
    {
        $meta = $this->prefix . 'usermeta';
        $rows = $this->db->select("SELECT user_id AS id, meta_key AS name, meta_value AS value FROM {$meta} WHERE meta_key IN (?, ?) LIMIT " . self::MAX_ROWS, ['_application_passwords', 'session_tokens']);
        foreach ($rows as $row) {
            $id = (int) $row['id'];
            $data = self::unserializeSafe((string) $row['value']);
            if (!is_array($data)) {
                continue;
            }
            if ($row['name'] === '_application_passwords') {
                $this->applicationPasswords($id, $data);
            } elseif (isset($this->admins[$id])) {
                $this->adminSessions($id, $data);
            }
        }
        if ($hasOptions) {
            $this->adminEmails();
        }
    }

    private function applicationPasswords(int $id, array $entries): void
    {
        $meta = $this->prefix . 'usermeta';
        foreach (array_values($entries) as $index => $entry) {
            if (!is_array($entry)) {
                continue;
            }
            $created = (int) ($entry['created'] ?? 0);
            $used = (int) ($entry['last_used'] ?? 0);
            $evidence = Util::clean((string) ($entry['name'] ?? 'unnamed'), 60)
                . ', created ' . ($created > 0 ? gmdate('Y-m-d', $created) : 'unknown')
                . ', last used ' . ($used > 0 ? gmdate('Y-m-d', $used) : 'never')
                . (empty($entry['last_ip']) ? '' : ' from ' . Util::clean((string) $entry['last_ip'], 45));
            $admin = isset($this->admins[$id]);
            $recent = $created > $this->now - $this->recentDays * 86400;
            $rule = $admin && $recent ? 'DB-APP-PASSWORD-RECENT' : 'DB-APP-PASSWORD';
            $severity = $admin ? ($recent ? 'high' : 'medium') : 'low';
            $this->report->add(new Finding($rule, $severity, 'database', ($admin ? 'Admin account' : 'Account') . ' has an application password',
                "db:{$meta}/user_id={$id}/application_password/{$index}", null, $evidence,
                'These passwords keep working after the login password changes. Revoke any you do not recognize.'));
        }
    }

    private function adminSessions(int $id, array $sessions): void
    {
        $meta = $this->prefix . 'usermeta';
        $ips = [];
        $active = 0;
        foreach ($sessions as $session) {
            if (!is_array($session) || (int) ($session['expiration'] ?? 0) <= $this->now) {
                continue;
            }
            $active++;
            if (!empty($session['ip'])) {
                $ips[Util::clean((string) $session['ip'], 45)] = true;
            }
        }
        if ($active === 0) {
            return;
        }
        $many = count($ips) >= 3;
        $this->report->add(new Finding($many ? 'DB-ADMIN-SESSIONS-MANY' : 'DB-ADMIN-SESSIONS', $many ? 'medium' : 'info', 'database',
            $many ? 'Admin is logged in from several IP addresses' : 'Admin has active login sessions',
            "db:{$meta}/user_id={$id}/session_tokens", null, Progress::plural($active, 'session') . ' from ' . implode(', ', array_slice(array_keys($ips), 0, 6)),
            'Stolen sessions survive a password change until salts are rotated. Confirm these addresses.'));
    }

    private function adminEmails(): void
    {
        if ($this->admins === [] || !$this->hasColumn('users', 'user_email')) {
            return;
        }
        $users = $this->prefix . 'users';
        $expected = $this->report->siteHosts;
        $owner = strtolower((string) substr((string) strrchr((string) $this->option('admin_email'), '@'), 1));
        if ($owner !== '') {
            $expected[] = $owner;
        }
        if ($expected === []) {
            return;
        }
        foreach ($this->db->select("SELECT ID AS id, user_login AS login, user_email AS email FROM {$users} ORDER BY ID LIMIT " . self::MAX_ROWS) as $row) {
            $id = (int) $row['id'];
            if (!isset($this->admins[$id])) {
                continue;
            }
            $domain = strtolower((string) substr((string) strrchr((string) $row['email'], '@'), 1));
            $own = false;
            foreach ($expected as $known) {
                if ($domain === $known || substr($domain, -strlen('.' . $known)) === '.' . $known) {
                    $own = true;
                }
            }
            if ($domain !== '' && !$own) {
                $this->report->add(new Finding('DB-ADMIN-EMAIL-DOMAIN', 'low', 'database', 'Admin email uses an outside domain', "db:{$users}/{$id}", null,
                    Util::clean((string) $row['login'], 60) . ', ' . Util::clean($domain, 80), 'Agencies and personal addresses are common. Confirm this person should be an admin.'));
            }
        }
    }

    private function postmeta(): void
    {
        $table = $this->prefix . 'postmeta';
        $needles = ['%<?php%', '%eval(%', '%base64_decode%', '%gzinflate%', '%document.write(unescape%', '%document.write(atob%', '%<iframe%'];
        $where = implode(' OR ', array_fill(0, count($needles), 'meta_value LIKE ?'));
        $last = 0;
        $seen = 0;
        while (true) {
            $rows = $this->db->select("SELECT meta_id AS id, post_id AS post, meta_key AS name, meta_value AS value FROM {$table} WHERE meta_id > ? AND ({$where}) ORDER BY meta_id LIMIT " . self::BATCH, array_merge([$last], $needles));
            if ($rows === []) {
                return;
            }
            foreach ($rows as $row) {
                $last = (int) $row['id'];
                $this->progress->update(++$seen, null, 'post metadata');
                $hit = self::payload((string) $row['value']);
                // Page builders store ordinary scripts here, so only code-like payloads are reported.
                if ($hit !== null && $hit[0] === 'high') {
                    $this->report->add(new Finding('DB-POSTMETA-PAYLOAD', 'high', 'database', "Post metadata contains {$hit[1]}", "db:{$table}/{$last}", null,
                        'post ' . (int) $row['post'] . ', ' . Util::clean((string) $row['name'], 50) . ': ' . $hit[2], 'Injected metadata is rendered by themes and is easy to miss.'));
                }
                if ($seen >= self::MAX_ROWS) {
                    $this->report->gap('Stopped reading post metadata after ' . self::MAX_ROWS . ' candidate rows.');
                    return;
                }
            }
        }
    }

    private function comments(): void
    {
        $table = $this->prefix . 'comments';
        $needles = ['%<script%', '%<iframe%', '%<?php%', '%base64_decode%', '%document.write(%'];
        $where = implode(' OR ', array_fill(0, count($needles), 'comment_content LIKE ?'));
        $last = 0;
        $seen = 0;
        while (true) {
            $rows = $this->db->select("SELECT comment_ID AS id, comment_approved AS approved, comment_content AS content FROM {$table} WHERE comment_ID > ? AND comment_approved NOT IN ('spam', 'trash') AND ({$where}) ORDER BY comment_ID LIMIT " . self::BATCH, array_merge([$last], $needles));
            if ($rows === []) {
                return;
            }
            foreach ($rows as $row) {
                $last = (int) $row['id'];
                $this->progress->update(++$seen, null, 'comments');
                $hit = self::payload((string) $row['content']);
                if ($hit !== null) {
                    $approved = (string) $row['approved'] === '1';
                    $this->report->add(new Finding('DB-COMMENT-PAYLOAD', $approved ? $hit[0] : 'low', 'database', ($approved ? 'Approved' : 'Pending') . " comment contains {$hit[1]}", "db:{$table}/{$last}", null, $hit[2],
                        'WordPress normally strips this markup from comments, so its presence is unusual.'));
                }
                if ($seen >= self::MAX_ROWS) {
                    $this->report->gap('Stopped reading comments after ' . self::MAX_ROWS . ' candidate rows.');
                    return;
                }
            }
        }
    }

    /** Published spam is reported per site, because one campaign can create thousands of posts. */
    private function spamContent(bool $hasOptions): void
    {
        $table = $this->prefix . 'posts';
        $this->spamTerms($table);
        $this->hiddenLinks($table);
        $language = $hasOptions ? strtolower((string) $this->option('WPLANG')) : '';
        if (strpos($language, 'ja') !== 0 && stripos($this->site->locale, 'ja') !== 0) {
            $this->japaneseTitles($table);
        }
    }

    private function spamTerms(string $table): void
    {
        $where = [];
        $params = [];
        foreach (Util::SPAM_TERMS as $term) {
            $where[] = 'post_title LIKE ? OR post_content LIKE ?';
            $params[] = "%{$term}%";
            $params[] = "%{$term}%";
        }
        $ids = [];
        $terms = [];
        $last = 0;
        while (count($ids) < self::MAX_ROWS) {
            $rows = $this->db->select("SELECT ID AS id, post_title AS title, post_content AS content FROM {$table} WHERE ID > ? AND post_status = 'publish' AND post_type <> 'revision' AND (" . implode(' OR ', $where) . ') ORDER BY ID LIMIT ' . self::BATCH, array_merge([$last], $params));
            if ($rows === []) {
                break;
            }
            foreach ($rows as $row) {
                $last = (int) $row['id'];
                $term = Util::spamTerm($row['title'] . ' ' . $row['content']);
                if ($term !== null) {
                    $ids[] = $last;
                    $terms[$term] = true;
                }
            }
        }
        if ($ids !== []) {
            $this->report->add(new Finding('DB-SPAM-CONTENT', count($ids) >= 3 ? 'high' : 'medium', 'database', 'Published content contains gambling or pharma spam', "db:{$table}", null,
                Progress::plural(count($ids), 'post') . ' (' . implode(', ', array_keys($terms)) . '), e.g. IDs ' . implode(', ', array_slice($ids, 0, 8)),
                'SEO spam injections publish content like this. Confirm it does not belong on the site.'));
        }
    }

    private function hiddenLinks(string $table): void
    {
        $pattern = '/<(?:div|span|p)\b[^>]*style\s*=\s*["\'][^"\']*(?:display\s*:\s*none|visibility\s*:\s*hidden|text-indent\s*:\s*-\d{3,}|(?:left|top)\s*:\s*-\d{3,})[^"\']*["\'][^>]*>(?:(?!<\/(?:div|span|p)>).){0,400}?<a\s[^>]*href\s*=\s*["\']https?:\/\/([^\/"\']+)/is';
        $ids = [];
        $last = 0;
        $read = 0;
        while ($read < self::MAX_ROWS) {
            $rows = $this->db->select("SELECT ID AS id, post_content AS content FROM {$table} WHERE ID > ? AND post_status = 'publish' AND post_type <> 'revision' AND post_content LIKE '%<a %' AND (post_content LIKE '%display:%none%' OR post_content LIKE '%visibility:%hidden%' OR post_content LIKE '%text-indent:%-%' OR post_content LIKE '%left:%-%' OR post_content LIKE '%top:%-%') ORDER BY ID LIMIT " . self::BATCH, [$last]);
            if ($rows === []) {
                break;
            }
            foreach ($rows as $row) {
                $last = (int) $row['id'];
                $read++;
                if (preg_match($pattern, (string) $row['content'], $m) && !$this->isOwnHost(strtolower($m[1]))) {
                    $ids[] = $last;
                }
            }
        }
        if ($ids !== []) {
            $this->report->add(new Finding('DB-HIDDEN-LINKS', 'medium', 'database', 'Posts contain links hidden with CSS', "db:{$table}", null,
                Progress::plural(count($ids), 'post') . ', e.g. IDs ' . implode(', ', array_slice($ids, 0, 8)),
                'Hidden links are a common way to sell search ranking from hacked sites.'));
        }
    }

    private function isOwnHost(string $host): bool
    {
        $host = ConfigAuditor::host($host);
        foreach ($this->report->siteHosts as $known) {
            if ($host === $known || substr($host, -strlen('.' . $known)) === '.' . $known) {
                return true;
            }
        }
        return false;
    }

    private function japaneseTitles(string $table): void
    {
        $ids = [];
        $last = 0;
        $read = 0;
        while ($read < self::MAX_ROWS) {
            $rows = $this->db->select("SELECT ID AS id, post_title AS title FROM {$table} WHERE ID > ? AND post_status = 'publish' AND post_type <> 'revision' ORDER BY ID LIMIT " . self::BATCH, [$last]);
            if ($rows === []) {
                break;
            }
            foreach ($rows as $row) {
                $last = (int) $row['id'];
                $read++;
                if (preg_match('/[\x{3040}-\x{30FF}]{4,}/u', (string) $row['title'])) {
                    $ids[] = $last;
                }
            }
        }
        if ($ids !== []) {
            $this->report->add(new Finding('DB-SPAM-JAPANESE', count($ids) >= 3 ? 'high' : 'medium', 'database', 'Japanese post titles on a non-Japanese site', "db:{$table}", null,
                Progress::plural(count($ids), 'post') . ', e.g. IDs ' . implode(', ', array_slice($ids, 0, 8)),
                'This is the signature of the Japanese keyword hack.'));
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
            $this->report->add(new Finding($hit['rule'], $hit['severity'], $hit['category'] ?? 'behavior', $hit['title'], $path, $hit['line'], $hit['evidence'], $hit['why']));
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
