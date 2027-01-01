<?php

namespace WPAVScan;

/** Flags unverified code in places attackers favor, even when the code itself looks clean. */
final class InventoryScanner
{
    const DROPINS = [
        'advanced-cache.php', 'db.php', 'db-error.php', 'install.php', 'maintenance.php', 'object-cache.php',
        'php-error.php', 'fatal-error-handler.php', 'sunrise.php', 'blog-deleted.php', 'blog-inactive.php', 'blog-suspended.php',
    ];

    const CORE_ROOT = ['index', 'wp-activate', 'wp-blog-header', 'wp-comments-post', 'wp-config', 'wp-config-sample', 'wp-cron', 'wp-links-opml', 'wp-load', 'wp-login', 'wp-mail', 'wp-settings', 'wp-signup', 'wp-trackback', 'xmlrpc'];
    /** Plugins and hosts create these, so PHP inside them is shown as a low-priority lead. */
    const KNOWN_CONTENT_FOLDERS = ['cache', 'languages', 'upgrade', 'wflogs', 'wp-rocket-config', 'w3tc-config', 'litespeed', 'et-cache', 'ai1wm-backups', 'updraft', 'backups'];
    const MIN_DOORWAY_PAGES = 5;
    const IMAGE_FILE = '/\.(?:jpe?g|png|gif|webp|ico|bmp)$/i';

    /** Scripts that other interpreters run, and pages that Apache runs as server-side includes. */
    const SCRIPT_FILE = '/\.(?:pl|py|cgi|sh|rb|lua|asp|aspx|ashx|jsp|jspx|cfm|shtml?|stm)$/i';
    const PHP_EXTENSION = '/^(?:php\d*|phtml|phar|pht|phps|inc)$/i';
    /** Server-side include pages have always used these names. */
    const SSI_EXTENSION = '/^(?:shtml?|stm|html?)$/i';

    private $report;
    private $progress;
    private $foreign = [];
    private $staticPages = [];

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
                $data = $file['size'] <= Util::MAX_FILE_BYTES ? Util::read($file['abs']) : null;
                $this->script($path, $data);
                if ($data !== null) {
                    $this->hiddenPhp($path, $data);
                }
            } elseif (preg_match(self::IMAGE_FILE, $base) && $file['size'] <= Util::MAX_FILE_BYTES) {
                $data = Util::read($file['abs']);
                if ($data !== null) {
                    $this->polyglot($path, $data);
                }
            }
        }
        $this->reportFolders($files);
    }

    private function reportFolders(array $files): void
    {
        foreach ($this->foreign as $folder => $paths) {
            $known = strpos($folder, 'wp-content/') === 0 && in_array(substr($folder, 11), self::KNOWN_CONTENT_FOLDERS, true);
            $nested = isset($files[$folder . '/wp-includes/version.php']);
            $why = $nested ? 'This looks like a separate WordPress install. Scan it on its own.'
                : ($known ? 'Plugins and hosts use this folder, but it rarely needs executable code.' : 'WordPress does not use this folder. Confirm which application it belongs to.');
            $this->flag('INV-UNKNOWN-FOLDER', $known || $nested ? 'low' : 'medium', 'PHP code in a folder outside WordPress', $folder, $why, null,
                Progress::plural(count($paths), 'code file') . ', e.g. ' . $paths[0]);
        }
        foreach ($this->staticPages as $folder => $paths) {
            $many = count($paths) >= self::MIN_DOORWAY_PAGES;
            $this->flag($many ? 'INV-DOORWAY-PAGES' : 'INV-STATIC-PHP-PAGE', $many ? 'high' : 'low', $many ? 'Folder of generated pages saved as .php' : 'Static HTML page saved as .php', $folder,
                $many ? 'SEO spam campaigns generate pages like these to rank for unrelated keywords.' : 'This has no PHP code, which can indicate a planted page.', null,
                Progress::plural(count($paths), 'page') . ', e.g. ' . $paths[0]);
        }
    }

    private function noteForeignFolder(string $path, ?string $code): void
    {
        if ($code !== null && (Util::isGuardedData($code) || Util::isDataOnlyPhp($code))) {
            return;
        }
        $parts = explode('/', $path);
        if (count($parts) < 2 || in_array($parts[0], ['wp-admin', 'wp-includes'], true)) {
            return;
        }
        if ($parts[0] !== 'wp-content') {
            $this->foreign[$parts[0]][] = $path;
        } elseif (count($parts) > 2 && !in_array($parts[1], ['uploads', 'plugins', 'themes', 'mu-plugins'], true)) {
            $this->foreign['wp-content/' . $parts[1]][] = $path;
        }
    }

    /** @param array|null $short a dangerous hit already found in short-tag code */
    private function polyglot(string $path, string $data, ?array $short = null): void
    {
        if (!self::hasImageMagic($data)) {
            return;
        }
        $short = $short ?? HiddenPhp::dangerousShortTag($data, $path);
        if ($short !== null || stripos($data, HiddenPhp::FULL_TAG) !== false) {
            $this->flag('INV-POLYGLOT', 'critical', 'Image file contains PHP code', $path, 'Image and PHP polyglots pass upload filters and are then loaded as code.', $short['line'] ?? null, $short['evidence'] ?? null);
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
        if ($code !== null) {
            $this->fakeCorePlugin($path, $code);
        }
        if ($code !== null && strpos($code, '<?') === false && preg_match('/<html\b/i', $code) && preg_match('/<title\b/i', $code)) {
            $this->staticPages[dirname($path)][] = $path;
        } else {
            $this->noteForeignFolder($path, $code);
        }

        // Plugins and themes commonly generate styles and scripts from .css.php and .js.php files.
        $assetTemplate = Util::componentRoot($path) !== null && preg_match('/\.(?:css|js)\.php$/i', $base);
        if (!$assetTemplate && preg_match('/\.(jpe?g|png|gif|webp|svg|ico|bmp|pdf|txt|css|js|zip)\.[a-z0-9]+$/i', $base)) {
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
            $this->flag('INV-CODE-IN-ASSET-DIR', 'low', 'PHP file inside an asset folder', $path, 'Payloads are often disguised as theme or plugin assets.');
        }
    }

    private function hiddenPhp(string $path, string $data): void
    {
        if (stripos($data, HiddenPhp::FULL_TAG) !== false) {
            $this->flag('INV-PHP-IN-MEDIA', 'high', 'PHP code embedded in a non-code upload', $path, 'Media files should not contain PHP open tags.');
            $this->polyglot($path, $data);
            return;
        }
        $short = HiddenPhp::dangerousShortTag($data, $path);
        if ($short !== null) {
            $this->flag('INV-PHP-IN-MEDIA', 'high', 'PHP code embedded in a non-code upload', $path, $short['title'] . '. The code uses a short open tag.', $short['line'], $short['evidence']);
            $this->polyglot($path, $data, $short);
        }
    }

    /** Uploads may also hold scripts for other interpreters, which run when a handler rule allows it. */
    private function script(string $path, ?string $data): void
    {
        $page = (bool) preg_match('/\.(?:shtml?|stm)$/i', $path);
        if ($page && $data !== null && preg_match('/<!--#\s*exec\s+(?:cmd|cgi)\b[^>]*/i', $data, $m, PREG_OFFSET_CAPTURE)) {
            $this->flag('INV-SCRIPT-IN-UPLOADS', 'high', 'Uploaded page runs a system command', $path, 'Apache runs this command when server-side includes are on.', substr_count($data, "\n", 0, $m[0][1]) + 1, $m[0][0]);
            return;
        }
        $shebang = $data !== null && preg_match('/^#!\s*\/[^\r\n]*/', $data, $m) ? $m[0] : null;
        if ($shebang !== null || preg_match(self::SCRIPT_FILE, $path)) {
            $this->flag('INV-SCRIPT-IN-UPLOADS', 'medium', 'Script file in uploads', $path, 'Uploads should hold media. This runs if the server or an .htaccess file allows scripts here.', $shebang === null ? null : 1, $shebang);
        }
    }

    private function htaccess(string $path, array $file): void
    {
        $text = Util::read($file['abs']);
        if ($text === null) {
            return;
        }
        $block = null;
        $inIf = false;
        // Hardening guides map scripts to cgi-script and then turn CGI off, which blocks them.
        $cgi = self::option($text, 'ExecCGI');
        $ssi = self::option($text, 'Includes') !== false;
        $symlinkLine = null;
        $symlinkStrong = false;
        foreach (preg_split('/\R/', $text) as $i => $line) {
            $trim = trim($line);
            if ($trim === '' || $trim[0] === '#') {
                continue;
            }
            if (preg_match('/^<Files(?:Match)?\b(.*)>/i', $trim, $open)) {
                $block = $open[1];
                $this->lockout($path, $block, $i + 1, $trim);
            } elseif (stripos($trim, '</Files') === 0) {
                $block = null;
            } elseif (preg_match('/^<(\/?)(?:If|ElseIf|Else)\b/i', $trim, $condition)) {
                $inIf = $condition[1] === '';
            }
            $setsPhp = (bool) preg_match('/^(?:SetHandler|ForceType)\b.*php/i', $trim);
            if ($setsPhp && $block !== null && (preg_match('/jpe?g|png|gif|ico|txt|css|svg|pdf|\bjs\b/i', $block) || preg_match('/^\s*~?\s*["\']?\^?\.?\*?\$?["\']?\s*$/', $block))) {
                $this->flag('CFG-HTACCESS-HANDLER', 'high', '.htaccess runs non-PHP files as PHP', $path, 'This lets an image or text file execute as code.', $i + 1, $trim);
            } elseif ($setsPhp && $block === null && !$inIf) {
                $this->flag('CFG-HTACCESS-HANDLER', 'high', '.htaccess runs every file as PHP', $path, 'The rule is not limited to .php files, so an image or text file can execute as code.', $i + 1, $trim);
            }
            $this->scriptHandler($path, $trim, $i + 1, $block, $cgi, $ssi);
            if (preg_match('/^DirectoryIndex\s+(.+)$/i', $trim, $index)) {
                foreach (preg_split('/\s+/', $index[1]) as $position => $entry) {
                    $code = (bool) preg_match('/\.ph(?:p\d?|tml|ar)$/i', $entry);
                    if (($code || preg_match('/\.(?:html?|txt)$/i', $entry)) && !preg_match('#^/?index\.(?:php\d?|html?)$#i', $entry)) {
                        $this->flag('CFG-HTACCESS-DIRINDEX', $code && $position === 0 ? 'high' : 'medium', '.htaccess loads a custom script as the directory index', $path,
                            'Attackers use DirectoryIndex to run their script before WordPress.', $i + 1, $trim);
                        break;
                    }
                }
            }
            if ($block !== null && preg_match('/^(?:Deny\s+from\s+all|Require\s+all\s+denied)/i', $trim) && $path === '.htaccess' && !self::isLockoutSignature($block)
                && preg_match('/^\s*["\']?(?:\\\\?\.|\*\.)\(?[^"\']*php/i', $block)) {
                $this->flag('CFG-HTACCESS-LOCKOUT', 'medium', 'Root .htaccess blocks PHP files', $path, 'This can lock the owner out while an attacker\'s allowed file keeps working.', $i + 1, $trim);
            }
            if (preg_match('/^AddType\s+text\/(?:plain|html)\b.*\.ph(?:p|tml)\b/i', $trim) || preg_match('/^AddHandler\s+\S*(?:txt|text)\S*\s+.*\.php\b/i', $trim)) {
                $this->flag('CFG-HTACCESS-SOURCE', 'high', '.htaccess serves PHP source as plain text', $path, 'Attackers use this to read wp-config.php and other secrets.', $i + 1, $trim);
            }
            if (preg_match('/^Options\b/i', $trim) && stripos($trim, 'Indexes') !== false && stripos($trim, 'FollowSymLinks') !== false) {
                $symlinkLine = $symlinkLine ?? [$i + 1, $trim];
                $symlinkStrong = $symlinkStrong || (bool) preg_match('/ExecCGI|\bIncludes\b/i', $trim);
            }
            if (preg_match('/^(?:HeaderName|ReadmeName)\b|^Satisfy\s+Any/i', $trim)) {
                $symlinkStrong = true;
            }
            if (preg_match('/^RewriteRule\s+\S+\s+\/?(?!index\.php)[\w-]+\.php\?\S*\$\d/i', $trim)) {
                $this->flag('CFG-HTACCESS-DOORWAY', 'medium', '.htaccess routes generated URLs to a script', $path, 'SEO spam uses rules like this to serve thousands of fake pages.', $i + 1, $trim);
            } else {
                $this->doorwayFolder($path, $trim, $i + 1);
            }
            if (preg_match('/^(AddHandler|AddType)\b.*php.*\.(jpe?g|png|gif|ico|txt|css|js|svg|pdf|html?)\b/i', $trim)) {
                $this->flag('CFG-HTACCESS-HANDLER', 'high', '.htaccess runs non-PHP files as PHP', $path, 'This lets an image or text file execute as code.', $i + 1, $trim);
            } elseif (preg_match('/^(?:AddHandler|AddType)\s+\S*php\S*\s+(.+)$/i', $trim, $handled) && ($odd = self::extensions($handled[1], self::PHP_EXTENSION)) !== []) {
                $this->flag('CFG-HTACCESS-HANDLER', 'medium', '.htaccess runs an unusual file type as PHP', $path, 'Files ending in .' . implode(', .', $odd) . ' execute as code. Confirm that you need this.', $i + 1, $trim);
            }
            if (preg_match('/auto_(prepend|append)_file/i', $trim)) {
                $this->flag('CFG-AUTO-PREPEND', 'high', 'PHP auto-prepend set in .htaccess', $path, 'This runs a chosen file before every PHP request.', $i + 1, $trim);
            }
            if (preg_match('/RewriteCond\s+%\{HTTP_(USER_AGENT|REFERER)\}.*(google|bing|yahoo|baidu|yandex)/i', $trim)) {
                $this->flag('CFG-HTACCESS-CLOAKING', 'medium', '.htaccess rule targets search engines', $path, 'SEO spam often serves different content to crawlers or search visitors.', $i + 1, $trim);
            }
        }
        if ($symlinkLine !== null && $symlinkStrong) {
            $this->flag('CFG-HTACCESS-SYMLINK', 'high', '.htaccess enables directory browsing through symlinks', $path, 'Symlink attacks use this to read files from other sites on the server.', $symlinkLine[0], $symlinkLine[1]);
        }
    }

    /** Handlers that run files through CGI or server-side includes, which give the same access as PHP. */
    private function scriptHandler(string $path, string $rule, int $line, ?string $block, ?bool $cgi, bool $ssi): void
    {
        if (!preg_match('/^(AddHandler|SetHandler|AddOutputFilter|SetOutputFilter)\s+["\']?(cgi-script|fcgid-script|fastcgi-script|server-parsed|INCLUDES)\b["\']?\s*(.*)$/i', $rule, $m)) {
            return;
        }
        $handler = strtolower($m[2]);
        if ($handler === 'server-parsed' || $handler === 'includes') {
            if (!$ssi) {
                return;
            }
            $odd = stripos($m[1], 'Add') === 0 ? self::extensions($m[3], self::SSI_EXTENSION) !== [] : ($block === null || !preg_match('/s?html?|stm/i', $block));
            $this->flag('CFG-HTACCESS-SSI', $odd ? 'high' : 'low', $odd ? '.htaccess runs other file types as server-side includes' : '.htaccess turns on server-side includes', $path,
                $odd ? 'A server-side include can run system commands, so an image or text file can execute.' : 'Old sites use this. Server-side includes can run system commands, so confirm that you need it.', $line, $rule);
            return;
        }
        // FastCGI is an ordinary way to run .php files.
        $extensions = self::extensions($m[3], $handler === 'cgi-script' ? '/^$/' : self::PHP_EXTENSION);
        $all = stripos($m[1], 'Set') === 0;
        if ($cgi === false || (!$all && $extensions === []) || ($all && $handler !== 'cgi-script' && $block !== null)) {
            return;
        }
        $usual = !$all && self::extensions(implode(' ', $extensions), '/^(?:cgi|pl|py|fcgi|fpl|php\d*)$/i') === [];
        $severity = $cgi === true && !$usual ? 'high' : 'medium';
        $this->flag('CFG-HTACCESS-CGI', $severity, '.htaccess runs files as CGI scripts', $path, 'Webshells use this to run Perl, Python, or shell scripts, often under a made-up extension.', $line, $rule);
    }

    /** Whether the last Options lines turn a feature on or off, or null when they do not mention it. */
    private static function option(string $text, string $name): ?bool
    {
        $state = null;
        preg_match_all('/^[ \t]*Options[ \t]+([^\r\n]+)/mi', $text, $lines);
        foreach ($lines[1] as $line) {
            foreach (preg_split('/\s+/', strtolower($line), -1, PREG_SPLIT_NO_EMPTY) as $word) {
                $plain = ltrim($word, '+-');
                if ($plain === strtolower($name) || $plain === 'all') {
                    $state = $word[0] !== '-';
                } elseif ($plain === 'none' || ($plain === 'includesnoexec' && $name === 'Includes')) {
                    $state = false;
                }
            }
        }
        return $state;
    }

    /** Extensions in a handler rule, which may be quoted or lack the dot, except the ones a pattern allows. */
    private static function extensions(string $list, string $allowed): array
    {
        $found = [];
        foreach (preg_split('/\s+/', $list, -1, PREG_SPLIT_NO_EMPTY) as $entry) {
            $entry = ltrim(trim($entry, '"\''), '.');
            if ($entry !== '' && $entry[0] === '#') {
                break;
            }
            if ($entry !== '' && !preg_match($allowed, $entry)) {
                $found[] = $entry;
            }
        }
        return $found;
    }

    /** Spam kits keep their pages in a random folder and send made-up URLs or a fake sitemap there. */
    private function doorwayFolder(string $path, string $rule, int $line): void
    {
        if (!preg_match('#^RewriteRule\s+(\S+)\s+/?((?!wp-(?:content|admin|includes)/)[\w.-]+(?:/[\w.-]+)*?)/((?:index(\\\\)?\.php)?\?\S*=\$\d\S*|\$\d)(?:\s|$)#i', $rule, $m)) {
            return;
        }
        $query = $m[3][0] !== '$';
        $sitemap = stripos($m[1], 'sitemap') !== false || preg_match('/\\\\?\.xml/i', $m[1]);
        if (!$query && !$sitemap) {
            return;
        }
        // A backslash in the target has no purpose. It comes from kits that reuse a pattern as the target.
        $kit = ($m[4] ?? '') !== '';
        $this->flag('CFG-HTACCESS-DOORWAY', $kit ? 'high' : 'medium', '.htaccess sends ' . ($sitemap ? 'sitemap' : 'made-up') . ' URLs to a separate folder', $path,
            "SEO spam kits hide their pages this way. Check what is in the folder {$m[2]}/.", $line, $rule);
    }

    /** Malware registers itself as a plugin that sounds like a part of WordPress. */
    private function fakeCorePlugin(string $path, string $code): void
    {
        if (!preg_match('#^wp-content/(?:plugins|mu-plugins)/(?:[^/]+/)?[^/]+$#', $path)) {
            return;
        }
        $head = substr($code, 0, 8192);
        if (!preg_match('/^[ \t\/*#@]*Plugin Name:[ \t]*(.+)$/mi', $head, $name)) {
            return;
        }
        $author = preg_match('/^[ \t\/*#@]*Author:[ \t]*(.+)$/mi', $head, $m) ? trim($m[1]) : '';
        $official = (bool) preg_match('/^(?:the\s+)?word\s?press(?:\.org|\.com)?(?:\s+(?:core|security|foundation|dev(?:elopment)?|team))*$/i', $author)
            || preg_match('#^[ \t\/*\#@]*Author URI:[ \t]*https?://(?:www\.)?wordpress\.(?:org|com)/?\s*$#mi', $head);
        $core = (bool) preg_match('/^(?:the\s+)?(?:word\s?press|wp)[\s_-]*(?:core|system|kernel|engine|base|main|security\s+(?:update|patch|core))\b/i', trim($name[1]));
        if ($official && $core) {
            $this->flag('INV-FAKE-CORE-PLUGIN', 'high', 'Plugin pretends to be part of WordPress', $path, 'WordPress core never ships as a plugin. Malware uses such names so owners leave it alone.', null, trim($name[1]) . ', author ' . $author);
        } elseif ($official) {
            $this->flag('INV-FAKE-CORE-PLUGIN', 'low', 'Plugin names WordPress as its author but does not match an official release', $path, 'Confirm where it came from.', null, trim($name[1]) . ', author ' . $author);
        }
    }

    private static function isLockoutSignature(string $block): bool
    {
        return stripos($block, 'suspected') !== false || (bool) preg_match('/PhP|pHp|PHp|phP|pHP/', $block);
    }

    private function lockout(string $path, string $block, int $line, string $text): void
    {
        if (self::isLockoutSignature($block)) {
            $this->flag('CFG-HTACCESS-LOCKOUT', 'high', '.htaccess uses a known malware lockout rule', $path, 'Malware uses this to block other PHP files, including cleanup tools, while keeping its own.', $line, $text);
        }
    }

    private function iniFile(string $path, array $file): void
    {
        $text = Util::read($file['abs']);
        if ($text === null) {
            return;
        }
        foreach (preg_split('/\R/', $text) as $i => $line) {
            if (preg_match('/^\s*(?:disable_functions|open_basedir)\s*=\s*["\']?(?:none)?["\']?\s*$|^\s*safe_mode\s*=\s*off\b|^\s*allow_url_include\s*=\s*(?:on|1)\b/i', $line)) {
                $this->flag('CFG-INI-WEAKENED', 'high', 'PHP security settings are turned off', $path, 'Webshells drop this file to re-enable blocked functions.', $i + 1, trim($line));
            }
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
