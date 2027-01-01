<?php

namespace WPAVScan;

/** Fetches official WordPress.org reference data over verified TLS and caches it outside the site. */
class ChecksumClient
{
    const OK = 'ok';
    const MISSING = 'missing';
    const ERROR = 'error';
    const MAX_DOWNLOAD = 104857600;
    const MISS_TTL = 86400;
    const ATTEMPTS = 3;

    private $cacheDir;
    private $offline;
    private $lastError = null;

    public function __construct(string $cacheDir, bool $offline = false)
    {
        $this->cacheDir = rtrim($cacheDir, '/');
        $this->offline = $offline;
        if (!is_dir($this->cacheDir)) {
            @mkdir($this->cacheDir, 0700, true);
        }
    }

    /** Why the most recent download failed, in words a person can act on. */
    public function lastError(): ?string
    {
        return $this->lastError;
    }

    /** @return array{status:string,files?:array<string,array{md5?:string[],sha256?:string[]}>} */
    public function core(string $version, string $locale): array
    {
        if (!self::safe($version) || !self::safe($locale)) {
            return ['status' => self::MISSING];
        }
        $url = 'https://api.wordpress.org/core/checksums/1.0/?version=' . rawurlencode($version) . '&locale=' . rawurlencode($locale);
        $got = $this->get($url);
        if ($got['status'] !== self::OK) {
            return $got;
        }
        $json = json_decode((string) file_get_contents($got['file']), true);
        if (!is_array($json) || !is_array($json['checksums'] ?? null) || $json['checksums'] === []) {
            return ['status' => self::MISSING];
        }
        $files = [];
        foreach ($json['checksums'] as $path => $md5) {
            if (is_string($md5)) {
                $files[$path] = ['md5' => [strtolower($md5)]];
            }
        }
        return ['status' => self::OK, 'files' => $files];
    }

    public function plugin(string $slug, string $version): array
    {
        if (!self::safe($slug) || !self::safe($version)) {
            return ['status' => self::MISSING];
        }
        $url = 'https://downloads.wordpress.org/plugin-checksums/' . rawurlencode($slug) . '/' . rawurlencode($version) . '.json';
        $got = $this->get($url);
        if ($got['status'] !== self::OK) {
            return $got;
        }
        $json = json_decode((string) file_get_contents($got['file']), true);
        if (!is_array($json) || !is_array($json['files'] ?? null) || $json['files'] === []) {
            return ['status' => self::MISSING];
        }
        $files = [];
        foreach ($json['files'] as $path => $entry) {
            if (!is_array($entry)) {
                continue;
            }
            $files[$path] = [
                'md5' => array_map('strtolower', array_values((array) ($entry['md5'] ?? []))),
                'sha256' => array_map('strtolower', array_values((array) ($entry['sha256'] ?? []))),
            ];
        }
        return ['status' => self::OK, 'files' => $files];
    }

    /** Themes have no checksum API, so hash the official release zip without extracting it. */
    public function theme(string $slug, string $version): array
    {
        if (!self::safe($slug) || !self::safe($version)) {
            return ['status' => self::MISSING];
        }
        if (!class_exists('ZipArchive')) {
            $this->lastError = 'the PHP zip extension is not available';
            return ['status' => self::ERROR];
        }
        $url = 'https://downloads.wordpress.org/theme/' . rawurlencode($slug) . '.' . rawurlencode($version) . '.zip';
        $got = $this->get($url);
        if ($got['status'] !== self::OK) {
            return $got;
        }
        $zip = new \ZipArchive();
        if ($zip->open($got['file']) !== true) {
            $this->lastError = 'a cached theme package could not be opened';
            return ['status' => self::ERROR];
        }
        $prefix = $slug . '/';
        $files = [];
        for ($i = 0; $i < $zip->numFiles; $i++) {
            $name = (string) $zip->getNameIndex($i);
            if (strpos($name, $prefix) !== 0 || substr($name, -1) === '/') {
                continue;
            }
            $data = $zip->getFromIndex($i);
            if ($data !== false) {
                $files[substr($name, strlen($prefix))] = ['sha256' => [hash('sha256', $data)]];
            }
        }
        $zip->close();
        return $files === [] ? ['status' => self::MISSING] : ['status' => self::OK, 'files' => $files];
    }

    private function get(string $url): array
    {
        $key = $this->cacheDir . '/' . hash('sha256', $url);
        if (is_file($key)) {
            return ['status' => self::OK, 'file' => $key];
        }
        $miss = $key . '.miss';
        if (is_file($miss) && time() - (int) filemtime($miss) < self::MISS_TTL) {
            return ['status' => self::MISSING];
        }
        if ($this->offline) {
            $this->lastError = '--offline is set and this data is not cached';
            return ['status' => self::ERROR];
        }
        if (!is_dir($this->cacheDir) || !is_writable($this->cacheDir)) {
            $this->lastError = "the cache directory {$this->cacheDir} is not writable";
            return ['status' => self::ERROR];
        }
        $tmp = $key . '.' . bin2hex(random_bytes(6)) . '.tmp';
        for ($attempt = 1; $attempt <= self::ATTEMPTS; $attempt++) {
            $code = $this->download($url, $tmp);
            if ($code !== 0 && $code !== 429 && $code < 500) {
                break;
            }
            if ($attempt < self::ATTEMPTS) {
                usleep(400000 * $attempt);
            }
        }
        if ($code === 200 && is_file($tmp) && filesize($tmp) > 0) {
            rename($tmp, $key);
            return ['status' => self::OK, 'file' => $key];
        }
        @unlink($tmp);
        if ($code === 404) {
            @touch($miss);
            return ['status' => self::MISSING];
        }
        if ($code !== 0) {
            $this->lastError = "WordPress.org returned HTTP {$code}";
        }
        return ['status' => self::ERROR];
    }

    /** @return int HTTP status, or 0 on transport failure */
    protected function download(string $url, string $dest): int
    {
        if (!function_exists('curl_init')) {
            $this->lastError = 'the PHP curl extension is not available';
            return 0;
        }
        $out = @fopen($dest, 'wb');
        if ($out === false) {
            $this->lastError = "the cache directory {$this->cacheDir} is not writable";
            return 0;
        }
        $curl = curl_init($url);
        curl_setopt_array($curl, [
            CURLOPT_FILE => $out,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTPS,
            CURLOPT_CONNECTTIMEOUT => 10,
            CURLOPT_TIMEOUT => 120,
            CURLOPT_USERAGENT => 'wpavscan/' . Cli::VERSION,
            CURLOPT_NOPROGRESS => false,
            CURLOPT_PROGRESSFUNCTION => function ($c, $total, $received) {
                return $received > self::MAX_DOWNLOAD ? 1 : 0;
            },
        ]);
        $ok = curl_exec($curl);
        $code = (int) curl_getinfo($curl, CURLINFO_RESPONSE_CODE);
        if (!$ok) {
            $this->lastError = Util::clean(curl_error($curl), 160);
        }
        fclose($out);
        return $ok ? $code : 0;
    }

    private static function safe(string $value): bool
    {
        return (bool) preg_match('/^[A-Za-z0-9][A-Za-z0-9._+-]{0,120}$/', $value);
    }
}
