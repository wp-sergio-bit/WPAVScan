<?php

namespace WPTriage;

/** Checks spots that survive a core reinstall: wp-config.php, robots.txt, static sitemaps, and static pages. */
final class ConfigAuditor
{
    const DANGEROUS = ['base64_decode', 'gzinflate', 'gzuncompress', 'str_rot13', 'assert', 'system', 'exec', 'shell_exec', 'passthru', 'popen', 'proc_open', 'file_get_contents', 'curl_exec', 'create_function'];
    const SOURCES = ['$_GET', '$_POST', '$_REQUEST', '$_COOKIE', '$_FILES'];

    const PAGE_BYTES = 262144;
    /** Pages that wait longer than this are usually notices, not doorways. */
    const INSTANT_SECONDS = 5;
    const SMALL_PAGE = 4096;

    private $report;

    public function __construct(Report $report)
    {
        $this->report = $report;
    }

    public function wpConfig(Site $site): void
    {
        if ($site->configPath === null) {
            return;
        }
        $code = Util::read($site->configPath);
        if ($code === null) {
            return;
        }
        $path = strpos($site->configPath, $site->root . '/') === 0 ? 'wp-config.php' : '../wp-config.php';
        $trailing = self::codeAfterSettings($code);
        if ($trailing === null) {
            return;
        }
        $severity = $trailing['danger'] ? 'critical' : ($trailing['include'] ? 'high' : 'medium');
        $this->report->add(new Finding('CFG-WPCONFIG-TRAILING-CODE', $severity, 'config', 'Code runs after WordPress is loaded in wp-config.php', $path, $trailing['line'], $trailing['text'],
            'Nothing should normally follow the wp-settings.php line, and this code survives a core reinstall.'));
    }

    /** @return array{line:int,text:string,danger:bool,include:bool}|null */
    public static function codeAfterSettings(string $code): ?array
    {
        $tokens = array_values(array_filter(Util::tokens($code), function ($token) {
            return !is_array($token) || !in_array($token[0], [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], true);
        }));
        $count = count($tokens);
        $start = null;
        for ($i = 0; $i < $count; $i++) {
            $token = $tokens[$i];
            if (!is_array($token) || !in_array($token[0], [T_REQUIRE, T_REQUIRE_ONCE, T_INCLUDE, T_INCLUDE_ONCE], true)) {
                continue;
            }
            for ($k = $i + 1; $k < $count; $k++) {
                if ($tokens[$k] === ';' || (is_array($tokens[$k]) && $tokens[$k][0] === T_CLOSE_TAG)) {
                    break;
                }
                if (is_array($tokens[$k]) && $tokens[$k][0] === T_CONSTANT_ENCAPSED_STRING && strpos($tokens[$k][1], 'wp-settings.php') !== false) {
                    $start = $k;
                }
            }
            if ($start !== null) {
                $start = $k + 1;
                break;
            }
        }
        if ($start === null) {
            return null;
        }
        $found = null;
        $danger = false;
        $include = false;
        $text = '';
        for ($i = $start; $i < $count; $i++) {
            $token = $tokens[$i];
            if (is_array($token) && ($token[0] === T_CLOSE_TAG || $token[0] === T_OPEN_TAG || ($token[0] === T_INLINE_HTML && trim($token[1]) === ''))) {
                continue;
            }
            if (!is_array($token) && $token === ';' && $found === null) {
                continue;
            }
            if (is_array($token)) {
                $found = $found ?? $token[2];
                if ($token[0] === T_EVAL || ($token[0] === T_VARIABLE && in_array($token[1], self::SOURCES, true))
                    || ($token[0] === T_STRING && in_array(strtolower($token[1]), self::DANGEROUS, true))) {
                    $danger = true;
                }
                if (in_array($token[0], [T_INCLUDE, T_INCLUDE_ONCE, T_REQUIRE, T_REQUIRE_ONCE], true)) {
                    $include = true;
                }
            }
            if (strlen($text) < 200) {
                $text .= (is_array($token) ? $token[1] : $token) . ' ';
            }
        }
        return $found === null ? null : ['line' => $found, 'text' => trim($text), 'danger' => $danger, 'include' => $include];
    }

    /** Runs after the database audit so the site's own hosts are known. */
    public function publicFiles(Site $site, array $files, array $verified): void
    {
        $hosts = $this->report->siteHosts;
        foreach (['WP_HOME', 'WP_SITEURL'] as $key) {
            if (isset($site->config[$key])) {
                $hosts[] = self::host((string) parse_url((string) $site->config[$key], PHP_URL_HOST));
            }
        }
        $hosts = array_values(array_unique(array_filter($hosts)));
        foreach ($files as $path => $file) {
            if (preg_match('/\.html?$/i', $path) && !$file['link'] && !isset($verified[$path])) {
                $this->page((string) $path, (string) Util::read($file['abs'], self::PAGE_BYTES), $hosts);
            }
            if (strpos($path, '/') !== false || $file['link'] || isset($verified[$path]) || $file['size'] > Util::MAX_FILE_BYTES) {
                continue;
            }
            if (strtolower($path) === 'robots.txt') {
                $this->robots($path, (string) Util::read($file['abs']), $hosts);
            } elseif (preg_match('/sitemap.*\.xml$/i', $path)) {
                $this->sitemap($path, (string) Util::read($file['abs']), $hosts);
            }
        }
    }

    private function page(string $path, string $html, array $hosts): void
    {
        $url = self::instantRedirect($html);
        if ($url === null || ($hosts !== [] && !self::isForeign($url, $hosts))) {
            return;
        }
        // Plugins and themes ship pages that forward to their online documentation.
        $severity = Util::componentRoot($path) !== null && !$this->report->strict() ? 'low' : ($hosts === [] ? 'medium' : 'high');
        $this->report->add(new Finding('CFG-HTML-REDIRECT', $severity, 'config', 'HTML page sends visitors to another site at once', $path, null, $url,
            $hosts === [] ? 'The site address is unknown, so check that this is not your own domain.' : 'Spam and phishing campaigns plant pages like this on hacked sites.'));
    }

    /** The absolute URL a page opens by itself without waiting, or null. */
    public static function instantRedirect(string $html): ?string
    {
        // Browsers ignore comments, and <noscript> only covers visitors without JavaScript.
        $html = (string) preg_replace('/<!--.*?-->|<noscript\b.*?<\/noscript>/is', '', $html);
        if (preg_match_all('/<meta\b[^>]*>/i', $html, $tags)) {
            foreach ($tags[0] as $tag) {
                if (preg_match('/http-equiv\s*=\s*["\']?refresh\b/i', $tag)
                    && preg_match('/content\s*=\s*["\']?\s*(\d+)(?:\.\d*)?\s*[;,]\s*(?:url\s*=)?\s*[\'"]?((?:https?:)?\/\/[^"\'\s>]+)/i', html_entity_decode($tag, ENT_NOQUOTES), $m)
                    && (int) $m[1] <= self::INSTANT_SECONDS) {
                    return $m[2];
                }
            }
        }
        // In a full page, a location change is usually the answer to a click. In a tiny one it is the whole purpose.
        if (strlen(trim($html)) <= self::SMALL_PAGE && preg_match_all('/<script\b[^>]*>(.*?)<\/script>/is', $html, $scripts)) {
            foreach ($scripts[1] as $js) {
                if (!preg_match('/\bfunction\b|=>|addEventListener/', $js)
                    && preg_match('/\blocation(?:\.href)?\s*(?:=|\.(?:replace|assign)\s*\()\s*["\']((?:https?:)?\/\/[^"\'\s]+)["\']/i', $js, $m)) {
                    return $m[1];
                }
            }
        }
        return null;
    }

    private function robots(string $path, string $text, array $hosts): void
    {
        foreach (preg_split('/\R/', $text) as $i => $line) {
            if (!preg_match('/^\s*Sitemap:\s*(\S+)/i', $line, $m)) {
                continue;
            }
            if (Util::spamTerm($m[1]) !== null || self::isForeign($m[1], $hosts)) {
                $this->report->add(new Finding('CFG-ROBOTS-SITEMAP', 'high', 'config', 'robots.txt points crawlers to a foreign or spam sitemap', $path, $i + 1, trim($line),
                    'SEO spam campaigns register their pages with search engines this way.'));
            }
        }
    }

    private function sitemap(string $path, string $xml, array $hosts): void
    {
        if (!preg_match_all('#<loc>\s*([^<\s]+)\s*</loc>#i', $xml, $m)) {
            return;
        }
        $spam = 0;
        $foreign = 0;
        $sample = null;
        foreach ($m[1] as $url) {
            $isSpam = Util::spamTerm(str_replace(['-', '_', '+', '%20'], ' ', $url)) !== null;
            $isForeign = self::isForeign($url, $hosts);
            if ($isSpam) {
                $spam++;
            }
            if ($isForeign) {
                $foreign++;
            }
            if (($isSpam || $isForeign) && $sample === null) {
                $sample = $url;
            }
        }
        if ($sample !== null) {
            $this->report->add(new Finding('CFG-SITEMAP-ROGUE', 'high', 'config', 'Static sitemap lists foreign or spam URLs', $path, null,
                "{$spam} spam, {$foreign} foreign of " . count($m[1]) . " URLs, e.g. {$sample}", 'Rogue sitemaps feed injected spam pages to search engines.'));
        }
    }

    private static function isForeign(string $url, array $hosts): bool
    {
        if ($hosts === []) {
            return false;
        }
        $host = self::host((string) parse_url($url, PHP_URL_HOST));
        if ($host === '') {
            return false;
        }
        foreach ($hosts as $known) {
            if ($host === $known || substr($host, -strlen('.' . $known)) === '.' . $known || substr($known, -strlen('.' . $host)) === '.' . $host) {
                return false;
            }
        }
        return true;
    }

    public static function host(string $host): string
    {
        return strtolower((string) preg_replace('/^www\./i', '', $host));
    }
}
