<?php

namespace WPTriage;

/**
 * Finds leftovers that a visitor could download or run: logs, database dumps, wp-config.php copies,
 * and emergency tools. Contents are never quoted, because these files hold passwords and personal data.
 */
final class ExposureScanner
{
    const HEAD = 65536;
    const CONFIG_COPY = '/^\.?#?wp-config(?:[._-]?(?:php|copy|backup|bak|old|orig(?:inal)?|save|tmp|txt|sample|prod|live|dev|\d+)|[ ()\d])*(?:~|#|\.sw[a-p])?$/i';
    const DUMP_NAME = '/\.sql(?:\.(?:gz|zip|bz2|xz|bak|old|txt))?$/i';
    const DUMP = '/\b(?:DROP\s+TABLE|CREATE\s+TABLE|LOCK\s+TABLES|INSERT\s+INTO)\b/i';
    const EMERGENCY_NAMES = ['emergency.php', 'wp-emergency.php', 'emergency-reset.php', 'reset.php', 'pw-reset.php', 'password-reset.php', 'reset-password.php', 'wp-reset.php'];
    const PASSWORD_CHANGE = '/\b(?:wp_hash_password|wp_set_password|update_user_meta|wp_update_user)\s*\(/i';

    private $report;
    private $files = [];
    private $blocked = [];

    public function __construct(Report $report)
    {
        $this->report = $report;
    }

    public function scan(array $files, array $verified): void
    {
        $this->files = $files;
        foreach ($files as $path => $file) {
            if ($file['link'] || $file['size'] === 0 || isset($verified[$path])) {
                continue;
            }
            $this->check((string) $path, $file);
        }
    }

    private function check(string $path, array $file): void
    {
        $base = strtolower(basename($path));
        $php = (bool) preg_match('/\.(?:php\d?|phtml|pht|phar)$/', $base);
        $inComponent = Util::componentRoot($path) !== null;

        if ($php) {
            $this->tool($path, $base, $file, $inComponent);
        } elseif (strpos($base, 'wp-config') !== false && preg_match(self::CONFIG_COPY, $base)) {
            $head = $this->head($file);
            if (preg_match('/DB_PASSWORD|b0VIM/', $head) && strpos($head, 'password_here') === false) {
                $this->flag('EXP-CONFIG-BACKUP', 'medium', 'Copy of wp-config.php can be downloaded', $path, $file, 'It is not run as PHP, so a visitor gets the database password and secret keys. Delete it and change both.');
            }
        } elseif (preg_match('/^debug(?:[._-][\w-]+)?\.log$/', $base) && !$inComponent) {
            $this->flag('EXP-DEBUG-LOG', 'medium', 'Debug log can be downloaded', $path, $file, 'Logs reveal file paths, plugin names, and sometimes personal data. Delete it and turn off WP_DEBUG_LOG or move the log.');
        } elseif (preg_match(self::DUMP_NAME, $base, $m)) {
            $this->dump($path, $base, $file, $inComponent);
        } elseif (preg_match('/^(?:dup-)?installer-(?:log|bootlog)(?:__?[\w-]+)?\.txt$/', $base) || preg_match('#(?:^|/)dup-installer/[^/]*log[^/]*\.txt$#i', $path)) {
            if ($base !== 'installer-log.txt' || preg_match('/DUPLICATOR/i', $this->head($file))) {
                $this->flag('EXP-DUPLICATOR', 'medium', 'Duplicator installer log can be downloaded', $path, $file, 'It lists server paths and database details from a site move. Delete the installer files.');
            }
        }
    }

    private function tool(string $path, string $base, array $file, bool $inComponent): void
    {
        if ($inComponent) {
            return;
        }
        if (in_array($base, self::EMERGENCY_NAMES, true)) {
            if (preg_match(self::PASSWORD_CHANGE, $this->head($file))) {
                $this->flag('EXP-EMERGENCY-RESET', 'high', 'Emergency password reset script was left on the site', $path, $file, 'Anyone who opens it can set a new admin password. Delete it.');
            }
            return;
        }
        $likely = strpos($base, 'searchreplace') !== false || strpos($base, 'srdb') !== false || preg_match('#(?:search-?replace|srdb|interconnect)[^/]*/#i', $path);
        if ($likely && preg_match('/interconnect|search\s*(?:and|&|\/|-)?\s*replace\s*(?:db|database)?/i', $this->head($file))) {
            $this->flag('EXP-SEARCH-REPLACE', 'high', 'Database search and replace tool was left on the site', $path, $file, 'It reads the database password from wp-config.php and lets a visitor change any table. Delete it.');
        } elseif (preg_match('/^(?:[\w-]+_)?installer(?:-backup)?\.php$/', $base) && preg_match('/DUPLICATOR|DUPX_/', $this->head($file))) {
            $this->flag('EXP-DUPLICATOR', 'high', 'Duplicator installer was left on the site', $path, $file, 'It can overwrite the site and its database. Delete it with the dup-installer folder.');
        }
    }

    private function dump(string $path, string $base, array $file, bool $inComponent): void
    {
        $head = $this->head($file);
        if (strncmp($head, "\x1F\x8B", 2) === 0 && function_exists('gzopen') && ($in = @gzopen($file['abs'], 'rb')) !== false) {
            $head = (string) gzread($in, self::HEAD);
            gzclose($in);
        }
        $packed = strncmp($head, "PK\x03\x04", 4) === 0 || preg_match('/\.(?:bz2|xz)$/', $base);
        // Plugins ship table definitions as .sql files. Those hold no site data.
        if ($inComponent ? !preg_match('/INSERT\s+INTO\s+[`"]?\w*(?:users|usermeta|options)\b/i', $head) : !$packed && !preg_match(self::DUMP, $head)) {
            return;
        }
        $this->flag('EXP-SQL-DUMP', 'medium', 'Database dump can be downloaded', $path, $file, 'A dump holds password hashes, email addresses, and secret keys. Move it out of the web root.');
    }

    private function head(array $file): string
    {
        return (string) Util::read($file['abs'], self::HEAD);
    }

    private function flag(string $rule, string $severity, string $title, string $path, array $file, string $why): void
    {
        if ($this->isBlocked($path)) {
            $severity = 'low';
            $why .= ' An .htaccess file appears to block access, which only works on Apache and LiteSpeed.';
        }
        $this->report->add(new Finding($rule, $severity, 'exposure', $title, $path, null, number_format($file['size']) . ' bytes', $why));
    }

    /** True when an .htaccess file in the same folder or a parent denies all access. The site root is not considered. */
    private function isBlocked(string $path): bool
    {
        for ($dir = dirname($path); $dir !== '.' && $dir !== ''; $dir = dirname($dir)) {
            if (!isset($this->blocked[$dir])) {
                $rules = $this->files[$dir . '/.htaccess'] ?? null;
                $text = $rules === null || $rules['link'] ? '' : (string) Util::read($rules['abs'], self::HEAD);
                // Rules inside a <Files> block cover only some files, so they do not count.
                $text = (string) preg_replace('/<Files(?:Match)?\b.*?<\/Files(?:Match)?>/is', '', $text);
                $this->blocked[$dir] = preg_match('/^\s*(?:deny\s+from\s+all|require\s+all\s+denied)\b/im', $text) ? 1 : 0;
            }
            if ($this->blocked[$dir] === 1) {
                return true;
            }
        }
        return false;
    }
}
