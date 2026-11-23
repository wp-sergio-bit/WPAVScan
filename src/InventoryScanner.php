<?php

namespace WPTriage;

/** Flags unverified code in places attackers favor, even when the code itself looks clean. */
final class InventoryScanner
{
    const DROPINS = [
        'advanced-cache.php', 'db.php', 'db-error.php', 'install.php', 'maintenance.php', 'object-cache.php',
        'php-error.php', 'fatal-error-handler.php', 'sunrise.php', 'blog-deleted.php', 'blog-inactive.php', 'blog-suspended.php',
    ];

    const CORE_ROOT = ['index', 'wp-activate', 'wp-blog-header', 'wp-comments-post', 'wp-config', 'wp-config-sample', 'wp-cron', 'wp-links-opml', 'wp-load', 'wp-login', 'wp-mail', 'wp-settings', 'wp-signup', 'wp-trackback', 'xmlrpc'];
    const IMAGE_FILE = '/\.(?:jpe?g|png|gif|webp|ico|bmp)$/i';

    private $report;
    private $progress;

    public function __construct(Report $report, ?Progress $progress = null)
    {
        $this->report = $report;
        $this->progress = $progress ?? Progress::off();
    }

    public function scan(Site $site, array $files, array $verified): void
    {
        $total = count($files);
        $index = 0;
        foreach ($files as $path => $file) {
            $this->progress->update(++$index, $total, $path);
            if (isset($verified[$path])) {
                continue;
            }
            if ($file['link']) {
                $this->symlink($site, $path, $file);
                continue;
            }
            $base = strtolower(basename($path));
            if (preg_match('/\.suspected$|\.php\.(?:vir|malware|infected|quarantine)$/', $base)) {
                $this->flag('INV-QUARANTINED-FILE', 'medium', 'File was renamed by a security tool', $path, 'A host or scanner quarantined this file, so it may show how the site was attacked.');
            }
            if ($base === '.htaccess') {
                $this->htaccess($path, $file);
            } elseif ($base === '.user.ini' || $base === 'php.ini') {
                $this->iniFile($path, $file);
            } elseif (Util::isExecutable($path)) {
                $this->codeFile($path, $file);
            } elseif (strpos($path, 'wp-content/uploads/') === 0) {
                $this->hiddenPhp($path, $file);
            } elseif (preg_match(self::IMAGE_FILE, $base) && $file['size'] <= Util::MAX_FILE_BYTES) {
                $data = Util::read($file['abs']);
                if ($data !== null) {
                    $this->polyglot($path, $data);
                }
            }
        }
    }

    private function polyglot(string $path, string $data): void
    {
        if (self::hasImageMagic($data) && stripos($data, '<?php') !== false) {
            $this->flag('INV-POLYGLOT', 'critical', 'Image file contains PHP code', $path, 'Image and PHP polyglots pass upload filters and are then loaded as code.');
        }
    }

    public static function hasImageMagic(string $data): bool
    {
        return strncmp($data, 'GIF8', 4) === 0 || strncmp($data, "\x89PNG", 4) === 0 || strncmp($data, "\xFF\xD8\xFF", 3) === 0
            || strncmp($data, 'BM', 2) === 0 || (strncmp($data, 'RIFF', 4) === 0 && substr($data, 8, 4) === 'WEBP');
    }

    private function typosquat(string $path): void
    {
        $name = strtolower((string) preg_replace('/\.[^.]+$/', '', $path));
        if (strpos($path, '/') !== false || in_array($name, self::CORE_ROOT, true)) {
            return;
        }
        foreach (self::CORE_ROOT as $core) {
            if (abs(strlen($core) - strlen($name)) <= 2 && levenshtein($name, $core) <= (strlen($core) <= 7 ? 1 : 2)) {
                $this->flag('INV-CORE-TYPOSQUAT', 'high', 'File name imitates a WordPress core file', $path, "This name is one small edit away from {$core}.php.");
                return;
            }
        }
    }

    private function codeFile(string $path, array $file): void
    {
        $code = $file['size'] <= Util::MAX_FILE_BYTES ? Util::read($file['abs']) : null;
        if ($code !== null && Util::isInertPhp($code)) {
            return;
        }
        $base = basename($path);
        if ($code !== null && self::hasImageMagic($code) && stripos($code, '<?') !== false && strncmp($code, 'BM', 2) !== 0) {
            $this->flag('INV-POLYGLOT', 'critical', 'PHP file starts with an image header', $path, 'Image and PHP polyglots pass upload filters and are then loaded as code.');
        }
        $this->typosquat($path);

        if (preg_match('/\.(jpe?g|png|gif|webp|svg|ico|bmp|pdf|txt|css|js|zip)\.[a-z0-9]+$/i', $base)) {
            $this->flag('INV-DOUBLE-EXTENSION', 'high', 'Code file disguised with a double extension', $path, 'A media-style name that ends in a PHP extension is a common webshell disguise.');
        }
        if ($base[0] === '.') {
            $this->flag('INV-HIDDEN-CODE', 'high', 'Hidden PHP file', $path, 'Dotfiles do not appear in many file managers.');
        }
        if (strpos($path, 'wp-content/uploads/') === 0) {
            if ($code !== null && Util::isGuardedData($code)) {
                $this->flag('INV-GUARDED-DATA', 'info', 'Data file protected by an exit guard', $path, 'The file exits before its contents, as plugin log files do. It cannot run on its own.');
            } else {
                $this->flag('INV-PHP-IN-UPLOADS', 'high', 'Executable code in uploads', $path, 'Uploads should hold media, not executable code.');
            }
        } elseif (strpos($path, 'wp-content/mu-plugins/') === 0) {
            $this->flag('INV-MU-PLUGIN', 'medium', 'Must-use plugin requires review', $path, 'MU-plugins always run and cannot be disabled from wp-admin.');
        } elseif (preg_match('#^wp-content/[^/]+$#', $path)) {
            if (in_array(strtolower($base), self::DROPINS, true)) {
                $this->flag('INV-DROPIN', 'medium', 'Drop-in requires review', $path, 'Drop-ins load early and can intercept core behavior.');
            } else {
                $this->flag('INV-WP-CONTENT-ROOT', 'high', 'Unknown code in wp-content root', $path, 'WordPress does not load arbitrary files from this location.');
            }
        } elseif (preg_match('#^wp-content/(?:plugins|themes)/(?!(?:.*/)?(?:src|lib|includes|vendor)/).+/(?:js|css|images?|img|fonts)/#', $path)
            && ($code === null || !Util::isDataOnlyPhp($code))) {
            // Case-sensitive: asset folders are lowercase, while Engine/CSS/ or Helper/Image/ are PHP namespaces.
            $this->flag('INV-CODE-IN-ASSET-DIR', 'medium', 'PHP file inside an asset folder', $path, 'Payloads are often disguised as theme or plugin assets.');
        }
    }

    private function hiddenPhp(string $path, array $file): void
    {
        if ($file['size'] > Util::MAX_FILE_BYTES) {
            return;
        }
        $data = Util::read($file['abs']);
        if ($data !== null && stripos($data, '<?php') !== false) {
            $this->flag('INV-PHP-IN-MEDIA', 'high', 'PHP code embedded in a non-code upload', $path, 'Media files should not contain PHP open tags.');
            $this->polyglot($path, $data);
        }
    }

    private function htaccess(string $path, array $file): void
    {
        $text = Util::read($file['abs']);
        if ($text === null) {
            return;
        }
        $block = null;
        foreach (preg_split('/\R/', $text) as $i => $line) {
            $trim = trim($line);
            if ($trim === '' || $trim[0] === '#') {
                continue;
            }
            if (preg_match('/^<Files(?:Match)?\b(.*)>/i', $trim, $open)) {
                $block = $open[1];
            } elseif (stripos($trim, '</Files') === 0) {
                $block = null;
            }
            if ($block !== null && preg_match('/^(?:SetHandler|ForceType)\b.*php/i', $trim) && preg_match('/jpe?g|png|gif|ico|txt|css|svg|pdf|\bjs\b/i', $block)) {
                $this->flag('CFG-HTACCESS-HANDLER', 'high', '.htaccess runs non-PHP files as PHP', $path, 'This lets an image or text file execute as code.', $i + 1, $trim);
            }
            if (preg_match('/^DirectoryIndex\s+(.+)$/i', $trim, $index)) {
                foreach (preg_split('/\s+/', $index[1]) as $position => $entry) {
                    if (preg_match('/\.ph(?:p\d?|tml|ar)$/i', $entry) && !preg_match('#^/?index\.php\d?$#i', $entry)) {
                        $this->flag('CFG-HTACCESS-DIRINDEX', $position === 0 ? 'high' : 'medium', '.htaccess loads a custom script as the directory index', $path,
                            'Attackers use DirectoryIndex to run their script before WordPress.', $i + 1, $trim);
                        break;
                    }
                }
            }
            if (preg_match('/^(AddHandler|AddType)\b.*php.*\.(jpe?g|png|gif|ico|txt|css|js|svg|pdf|html?)\b/i', $trim)) {
                $this->flag('CFG-HTACCESS-HANDLER', 'high', '.htaccess runs non-PHP files as PHP', $path, 'This lets an image or text file execute as code.', $i + 1, $trim);
            }
            if (preg_match('/auto_(prepend|append)_file/i', $trim)) {
                $this->flag('CFG-AUTO-PREPEND', 'high', 'PHP auto-prepend set in .htaccess', $path, 'This runs a chosen file before every PHP request.', $i + 1, $trim);
            }
            if (preg_match('/RewriteCond\s+%\{HTTP_(USER_AGENT|REFERER)\}.*(google|bing|yahoo|baidu|yandex)/i', $trim)) {
                $this->flag('CFG-HTACCESS-CLOAKING', 'medium', '.htaccess rule targets search engines', $path, 'SEO spam often serves different content to crawlers or search visitors.', $i + 1, $trim);
            }
        }
    }

    private function iniFile(string $path, array $file): void
    {
        $text = Util::read($file['abs']);
        if ($text === null) {
            return;
        }
        foreach (preg_split('/\R/', $text) as $i => $line) {
            if (!preg_match('/^\s*auto_(?:prepend|append)_file\s*=\s*["\']?([^"\';\s]+)/i', $line, $m) || strtolower($m[1]) === 'none') {
                continue;
            }
            $wordfence = basename($m[1]) === 'wordfence-waf.php';
            $this->flag('CFG-AUTO-PREPEND', $wordfence ? 'low' : 'high', 'PHP auto-prepend configured', $path,
                $wordfence ? 'This is the usual Wordfence firewall setup. Confirm the target file.' : 'This runs a chosen file before every PHP request.', $i + 1, trim($line));
        }
    }

    private function symlink(Site $site, string $path, array $file): void
    {
        $target = realpath($file['abs']);
        if ($target === false) {
            $target = (string) @readlink($file['abs']);
            $this->flag('INV-SYMLINK', 'low', 'Broken symlink', $path, 'The link target does not exist.', null, $target);
            return;
        }
        if ($target !== $site->root && strpos($target, $site->root . '/') !== 0) {
            $this->flag('INV-SYMLINK', 'medium', 'Symlink points outside the site', $path, 'Links can expose other sites or system files. The target was not scanned.', null, $target);
        }
    }

    private function flag(string $rule, string $severity, string $title, string $path, string $why, ?int $line = null, ?string $evidence = null): void
    {
        $this->report->add(new Finding($rule, $severity, 'location', $title, $path, $line, $evidence, $why));
    }
}
