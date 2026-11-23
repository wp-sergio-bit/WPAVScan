<?php

namespace WPTriage;

/** Reads site metadata as text. Nothing from the scanned site is ever included or executed. */
final class Site
{
    public $root;
    public $version;
    public $locale = 'en_US';
    public $configPath;
    public $config = [];
    public $tablePrefix = 'wp_';
    public $plugins = [];
    public $themes = [];

    public static function detect(string $path): self
    {
        $root = realpath($path);
        if ($root === false || !is_dir($root)) {
            throw new \RuntimeException("Path not found: {$path}");
        }
        $versionFile = Util::read($root . '/wp-includes/version.php');
        if ($versionFile === null) {
            throw new \RuntimeException("Not a WordPress root (wp-includes/version.php is missing): {$root}");
        }
        if (!preg_match('/^\s*\$wp_version\s*=\s*[\'"]([^\'"]+)[\'"]/m', $versionFile, $m)) {
            throw new \RuntimeException('Could not read the WordPress version from wp-includes/version.php');
        }

        $site = new self();
        $site->root = $root;
        $site->version = $m[1];
        if (preg_match('/^\s*\$wp_local_package\s*=\s*[\'"]([A-Za-z_]+)[\'"]/m', $versionFile, $l)) {
            $site->locale = $l[1];
        }
        $site->loadConfig();
        $site->plugins = $site->discoverPlugins();
        $site->themes = $site->discoverThemes();
        return $site;
    }

    private function loadConfig(): void
    {
        $candidates = [$this->root . '/wp-config.php'];
        if (!is_file(dirname($this->root) . '/wp-settings.php')) {
            $candidates[] = dirname($this->root) . '/wp-config.php';
        }
        foreach ($candidates as $candidate) {
            $code = Util::read($candidate);
            if ($code !== null) {
                $this->configPath = $candidate;
                $parsed = self::parseConfig($code);
                $this->config = $parsed['defines'];
                if ($parsed['prefix'] !== null) {
                    $this->tablePrefix = $parsed['prefix'];
                }
                return;
            }
        }
    }

    /** Extracts literal define() values and $table_prefix using the tokenizer only. */
    public static function parseConfig(string $code): array
    {
        $tokens = array_values(array_filter(@token_get_all($code), function ($t) {
            return !is_array($t) || !in_array($t[0], [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], true);
        }));
        $defines = [];
        $prefix = null;
        $count = count($tokens);
        for ($i = 0; $i < $count; $i++) {
            $t = $tokens[$i];
            if (!is_array($t)) {
                continue;
            }
            if ($t[0] === T_STRING && strtolower($t[1]) === 'define' && $i + 5 < $count
                && $tokens[$i + 1] === '(' && $tokens[$i + 3] === ',' && $tokens[$i + 5] === ')'
                && is_array($tokens[$i + 2]) && $tokens[$i + 2][0] === T_CONSTANT_ENCAPSED_STRING
                && is_array($tokens[$i + 4])) {
                $value = self::literal($tokens[$i + 4]);
                if ($value !== null) {
                    $defines[self::unquote($tokens[$i + 2][1])] = $value;
                }
            }
            if ($t[0] === T_VARIABLE && $t[1] === '$table_prefix' && ($tokens[$i + 1] ?? null) === '='
                && is_array($tokens[$i + 2] ?? null) && $tokens[$i + 2][0] === T_CONSTANT_ENCAPSED_STRING) {
                $prefix = self::unquote($tokens[$i + 2][1]);
            }
        }
        return ['defines' => $defines, 'prefix' => $prefix];
    }

    private static function literal(array $token)
    {
        if ($token[0] === T_CONSTANT_ENCAPSED_STRING) {
            return self::unquote($token[1]);
        }
        if ($token[0] === T_LNUMBER) {
            return (int) $token[1];
        }
        if ($token[0] === T_STRING) {
            $lower = strtolower($token[1]);
            if ($lower === 'true' || $lower === 'false') {
                return $lower === 'true';
            }
        }
        return null;
    }

    private static function unquote(string $literal): string
    {
        $inner = substr($literal, 1, -1);
        if ($literal[0] === "'") {
            return str_replace(["\\'", '\\\\'], ["'", '\\'], $inner);
        }
        return stripcslashes($inner);
    }

    private function discoverPlugins(): array
    {
        $dir = $this->root . '/wp-content/plugins';
        $out = [];
        foreach (@scandir($dir) ?: [] as $slug) {
            $abs = $dir . '/' . $slug;
            if ($slug[0] === '.' || is_link($abs) || !is_dir($abs)) {
                continue;
            }
            $version = null;
            foreach (glob($this->globEscape($abs) . '/*.php') ?: [] as $file) {
                $head = Util::read($file, 8192);
                if ($head !== null && preg_match('/^[ \t\/*#@]*Plugin Name:/mi', $head)) {
                    $version = self::headerValue($head, 'Version');
                    break;
                }
            }
            $out[$slug] = ['slug' => $slug, 'version' => $version];
        }
        return $out;
    }

    private function discoverThemes(): array
    {
        $dir = $this->root . '/wp-content/themes';
        $out = [];
        foreach (@scandir($dir) ?: [] as $slug) {
            $abs = $dir . '/' . $slug;
            if ($slug[0] === '.' || is_link($abs) || !is_dir($abs)) {
                continue;
            }
            $head = Util::read($abs . '/style.css', 8192);
            $out[$slug] = ['slug' => $slug, 'version' => $head === null ? null : self::headerValue($head, 'Version')];
        }
        return $out;
    }

    private function globEscape(string $path): string
    {
        return preg_replace('/([*?\[\]])/', '[$1]', $path);
    }

    private static function headerValue(string $head, string $name): ?string
    {
        if (preg_match('/^[ \t\/*#@]*' . preg_quote($name, '/') . ':[ \t]*(\S+)/mi', $head, $m)) {
            return $m[1];
        }
        return null;
    }
}
