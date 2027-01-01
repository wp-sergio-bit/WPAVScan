<?php

namespace WPAVScan;

/** Compares core, plugins and themes with official releases. Returns the set of proven-identical files. */
final class IntegrityScanner
{
    private $client;
    private $report;
    private $progress;
    private $step = 0;
    private $steps = 1;
    private $failed = [];

    public function __construct(ChecksumClient $client, Report $report, ?Progress $progress = null)
    {
        $this->client = $client;
        $this->report = $report;
        $this->progress = $progress ?? Progress::off();
    }

    /** @return array<string,bool> */
    public function scan(Site $site, array $files): array
    {
        $this->steps = 1 + count($site->plugins) + count($site->themes);
        $verified = $this->core($site, $files);
        $this->step = 1;
        foreach ($site->plugins as $plugin) {
            $this->component('plugin', $plugin, 'wp-content/plugins/', $files, $verified);
            $this->step++;
        }
        foreach ($site->themes as $theme) {
            $this->component('theme', $theme, 'wp-content/themes/', $files, $verified);
            $this->step++;
        }
        $this->progress->update($this->steps, $this->steps, '', true);
        if ($this->failed !== []) {
            $this->report->stats['reference_unavailable'] = $this->failed;
            $this->report->gap(Progress::plural(count($this->failed), 'component') . ' could not be verified because reference data was unavailable' . $this->reason() . '.');
        }
        $this->report->stats['verified'] = count($verified);
        return $verified;
    }

    private function core(Site $site, array $files): array
    {
        $this->progress->update(0, $this->steps, "core {$site->version}", true);
        $result = $this->client->core($site->version, $site->locale);
        if ($result['status'] !== ChecksumClient::OK && $site->locale !== 'en_US') {
            $result = $this->client->core($site->version, 'en_US');
        }
        if ($result['status'] !== ChecksumClient::OK) {
            $reason = $result['status'] === ChecksumClient::ERROR ? $this->reason() : '';
            $this->report->gap("Core checksums for WordPress {$site->version} are unavailable{$reason}, so core was not verified.");
            return [];
        }

        $verified = [];
        foreach ($result['files'] as $path => $hashes) {
            $this->progress->update(0, $this->steps, "core: {$path}");
            $exists = isset($files[$path]) && !$files[$path]['link'];
            if (strpos($path, 'wp-content/') === 0) {
                if ($exists && $this->matches($files[$path]['abs'], $hashes)) {
                    $verified[$path] = true;
                }
                continue;
            }
            // The sample config is commonly deleted after install. A symlink in its place is still reported.
            if ($path === 'wp-config-sample.php' && !isset($files[$path])) {
                continue;
            }
            if (!$exists) {
                $this->report->add(new Finding('INT-CORE-MISSING', 'medium', 'integrity', 'Core file is missing', $path, null, null,
                    'An official core file is absent or replaced by a symlink.'));
            } elseif ($this->matches($files[$path]['abs'], $hashes)) {
                $verified[$path] = true;
            } else {
                $code = Util::isExecutable($path);
                $this->report->add(new Finding('INT-CORE-MODIFIED', $code ? 'high' : 'medium', 'integrity', 'Core file differs from the official release', $path, null, null,
                    'Core should never be edited. Compare it with the official file, then replace it.'));
            }
        }

        foreach ($files as $path => $file) {
            if (isset($result['files'][$path]) || $file['link']) {
                continue;
            }
            $inCore = strpos($path, 'wp-admin/') === 0 || strpos($path, 'wp-includes/') === 0;
            $atRoot = strpos($path, '/') === false && Util::isExecutable($path) && $path !== 'wp-config.php';
            if (!$inCore && !$atRoot) {
                continue;
            }
            $severity = Util::isExecutable($path) ? 'high' : 'medium';
            $why = 'This file is not part of the official release for this WordPress version.';
            if ($path === 'wordfence-waf.php') {
                $severity = 'medium';
                $why = 'Normally created by Wordfence, but confirm its contents because the name is easy to imitate.';
            }
            $this->report->add(new Finding('INT-CORE-EXTRA', $severity, 'integrity', 'Unexpected file in core location', $path, null, null, $why));
        }
        return $verified;
    }

    private function component(string $type, array $item, string $base, array $files, array &$verified): void
    {
        $slug = $item['slug'];
        $this->progress->update($this->step, $this->steps, "{$type} {$slug}", true);
        $prefix = $base . $slug . '/';
        $local = [];
        foreach ($files as $path => $file) {
            if (strpos($path, $prefix) === 0) {
                $local[substr($path, strlen($prefix))] = $file;
            } elseif ($path > $prefix . "\xFF") {
                break;
            }
        }

        $result = ['status' => ChecksumClient::MISSING];
        if ($item['version'] !== null) {
            $result = $type === 'plugin'
                ? $this->client->plugin($slug, $item['version'])
                : $this->client->theme($slug, $item['version']);
        }
        if ($result['status'] === ChecksumClient::ERROR) {
            // A failed download says nothing about the component, so it is a coverage gap and not a finding.
            $this->failed[] = trim($type . ' ' . $slug . ' ' . (string) $item['version']);
            return;
        }
        if ($result['status'] !== ChecksumClient::OK) {
            $this->unverified($type, $slug, $item['version'], $prefix, $local, $verified);
            return;
        }

        $rulePrefix = 'INT-' . strtoupper($type);
        $label = ucfirst($type);
        foreach ($result['files'] as $rel => $hashes) {
            $this->progress->update($this->step, $this->steps, "{$slug}: {$rel}");
            $path = $prefix . $rel;
            if (isset($verified[$path])) {
                continue;
            }
            $exists = isset($local[$rel]) && !$local[$rel]['link'];
            $code = Util::isExecutable($rel);
            if (!$exists) {
                // Files absent from a plugin or theme are deliberately not reported.
                continue;
            }
            if ($this->matches($local[$rel]['abs'], $hashes)) {
                $verified[$path] = true;
            } else {
                $this->report->add(new Finding($rulePrefix . '-MODIFIED', $code ? 'high' : (preg_match('/(^|\/)(readme|changelog)[^\/]*$/i', $rel) ? 'info' : 'low'), 'integrity', "{$label} file differs from the official release", $path, null, null,
                    "Compare it with {$slug} {$item['version']} from WordPress.org."));
            }
        }
        foreach ($local as $rel => $file) {
            if (!isset($result['files'][$rel]) && !$file['link'] && Util::isExecutable($rel)) {
                $this->report->add(new Finding($rulePrefix . '-EXTRA', 'high', 'integrity', "Unexpected code file in {$type}", $prefix . $rel, null, null,
                    "This file is not in the official {$slug} {$item['version']} release."));
            }
        }
    }

    private function unverified(string $type, string $slug, ?string $version, string $prefix, array $local, array $verified): void
    {
        $count = 0;
        foreach ($local as $rel => $file) {
            if (Util::isExecutable($rel) && !isset($verified[$prefix . $rel])) {
                $count++;
            }
        }
        if ($count === 0) {
            return;
        }
        $this->report->stats['unverified_components'][] = trim($type . ' ' . $slug . ' ' . (string) $version);
        $this->report->add(new Finding('INV-UNVERIFIED-COMPONENT', 'info', 'inventory', "No official reference for {$type} {$slug}", rtrim($prefix, '/'), null,
            "{$count} code files, version " . ($version ?? 'unknown'),
            'Premium, custom, or removed code cannot be proven clean. Compare it with a vendor package.'));
    }

    private function reason(): string
    {
        $error = $this->client->lastError();
        return $error === null ? '' : ' (' . Util::clean($error, 180) . ')';
    }

    private function matches(string $abs, array $hashes): bool
    {
        if (!empty($hashes['sha256'])) {
            return in_array((string) @hash_file('sha256', $abs), $hashes['sha256'], true);
        }
        return !empty($hashes['md5']) && in_array((string) @md5_file($abs), $hashes['md5'], true);
    }
}
