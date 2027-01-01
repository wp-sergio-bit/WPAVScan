<?php
// Usage: php tests/benchmark.php <malware-collection> [--wp=7.1] [--cache=<dir>] [--json=<file>]
// Measures detection on a folder of samples, organized as <batch>/<path-where-found>.
// Samples are read and tokenized only. They are never included, executed, copied, or modified.
// The site tree is virtual, so each sample goes through the real scanner at its recorded path.

namespace WPAVScan\Tests;

use WPAVScan\ChecksumClient;
use WPAVScan\ConfigAuditor;
use WPAVScan\Finding;
use WPAVScan\Indicators;
use WPAVScan\Report;
use WPAVScan\Scanner;
use WPAVScan\Site;
use WPAVScan\Util;

spl_autoload_register(function ($class) {
    if (strpos($class, 'WPAVScan\\') === 0 && strpos($class, 'Tests') === false) {
        require dirname(__DIR__) . '/src/' . substr($class, 9) . '.php';
    }
});
error_reporting(E_ALL & ~E_DEPRECATED);
ini_set('display_errors', 'stderr');
ini_set('memory_limit', '2G');

$options = ['wp' => '7.1', 'cache' => sys_get_temp_dir() . '/wpavscan-benchmark-cache', 'json' => null];
$corpus = null;
foreach (array_slice($argv, 1) as $arg) {
    if (preg_match('/^--(wp|cache|json)=(.+)$/', $arg, $m)) {
        $options[$m[1]] = $m[2];
    } else {
        $corpus = $arg;
    }
}
if ($corpus === null || !is_dir($corpus)) {
    fwrite(STDERR, "Usage: php tests/benchmark.php <malware-collection> [--wp=7.1] [--cache=<dir>] [--json=<file>]\n");
    exit(2);
}
$corpus = rtrim((string) realpath($corpus), '/');

function kindOf(string $abs, string $data): string
{
    $base = strtolower(basename($abs));
    if ($base === '.ds_store' || preg_match('/\.(md|yml|yaml)$/', $base)) {
        return 'noise';
    }
    if (preg_match('/(^|\.)htaccess$/', $base)) {
        return 'htaccess';
    }
    if (preg_match('/\.ini$/', $base)) {
        return 'ini';
    }
    $tagged = (bool) preg_match('/<\?(?:php\b|=|\s)/i', $data);
    if (Util::isExecutable($base)) {
        return $tagged ? 'php' : 'php-no-tag';
    }
    if ($tagged) {
        return 'php-other-name';
    }
    if (preg_match('/\.m?js$/', $base)) {
        return 'js';
    }
    return preg_match('/\.html?$/', $base) ? 'html' : 'other';
}

function virtualPath(string $relative): string
{
    $parts = explode('/', $relative);
    array_shift($parts);
    $path = implode('/', $parts);
    return preg_match('#(?:^|/)(wp-(?:content|includes|admin)/.+)$#', $path, $m) ? $m[1] : $path;
}

function placement(string $path): string
{
    if (strpos($path, '/') === false) {
        return 'site root';
    }
    foreach (['wp-admin/' => 'wp-admin', 'wp-includes/' => 'wp-includes', 'wp-content/uploads/' => 'uploads', 'wp-content/plugins/' => 'plugins', 'wp-content/themes/' => 'themes', 'wp-content/mu-plugins/' => 'mu-plugins'] as $prefix => $label) {
        if (strpos($path, $prefix) === 0) {
            return $label;
        }
    }
    if (preg_match('#^wp-content/[^/]+$#', $path)) {
        return 'wp-content root';
    }
    return strpos($path, 'wp-content/') === 0 ? 'other wp-content' : 'custom folder';
}

$groups = [];
$seen = [];
$noise = 0;
$paths = [];
foreach (new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($corpus, \FilesystemIterator::SKIP_DOTS)) as $file) {
    if ($file->isFile() && !$file->isLink() && strpos($file->getPathname(), '/.github/') === false) {
        $paths[] = $file->getPathname();
    }
}
sort($paths, SORT_STRING);
foreach ($paths as $abs) {
    $relative = substr($abs, strlen($corpus) + 1);
    if (strpos($relative, '/') === false) {
        continue;
    }
    $sha = (string) hash_file('sha256', $abs);
    if (isset($seen[$sha])) {
        continue;
    }
    $seen[$sha] = true;
    $kind = kindOf($abs, (string) file_get_contents($abs, false, null, 0, Util::MAX_FILE_BYTES));
    if ($kind === 'noise') {
        $noise++;
        continue;
    }
    $batch = explode('/', $relative)[0];
    $virtual = virtualPath($relative);
    if ($kind === 'htaccess' && basename($virtual) !== '.htaccess') {
        $virtual = (dirname($virtual) === '.' ? '' : dirname($virtual) . '/') . '.htaccess';
    }
    while (isset($groups[$batch][$virtual])) {
        $virtual = (dirname($virtual) === '.' ? '' : dirname($virtual) . '/') . 'dup-' . basename($virtual);
    }
    $groups[$batch][$virtual] = ['abs' => $abs, 'relative' => $relative, 'kind' => $kind, 'size' => (int) filesize($abs)];
}

$rank = Finding::SEVERITIES;
$indicators = Indicators::load(dirname(__DIR__) . '/rules/indicators.json');
$scanner = new Scanner(new ChecksumClient($options['cache']), $indicators);
$results = [];
$folderRules = ['INV-UNKNOWN-FOLDER' => 1, 'INV-DOORWAY-PAGES' => 1, 'INV-STATIC-PHP-PAGE' => 1];
foreach ($groups as $batch => $samples) {
    $files = [];
    $site = new Site();
    $site->root = '/nonexistent-virtual-site';
    $site->version = $options['wp'];
    foreach ($samples as $virtual => $sample) {
        $files[$virtual] = ['abs' => $sample['abs'], 'size' => $sample['size'], 'link' => false, 'mtime' => 0, 'ctime' => 0];
        if (preg_match('#^wp-content/(plugins|themes)/([^/]+)/#', $virtual, $m)) {
            $site->{$m[1]}[$m[2]] = ['slug' => $m[2], 'version' => null];
        }
    }
    ksort($files, SORT_STRING);
    $report = new Report();
    $scanner->inspect($site, $files, $report);
    (new ConfigAuditor($report))->publicFiles($site, $files, []);
    $byFile = [];
    foreach ($report->findings('low') as $finding) {
        if (isset($files[$finding->path])) {
            $byFile[$finding->path][$finding->rule] = $finding->severity;
        } elseif (isset($folderRules[$finding->rule])) {
            foreach (array_keys($files) as $virtual) {
                $inside = $finding->path === '.' ? strpos($virtual, '/') === false : strpos($virtual, $finding->path . '/') === 0;
                if ($inside) {
                    $byFile[$virtual][$finding->rule] = $finding->severity;
                }
            }
        }
    }
    if (isset($samples['wp-config.php'])) {
        $trailing = ConfigAuditor::codeAfterSettings((string) file_get_contents($samples['wp-config.php']['abs']));
        if ($trailing !== null) {
            $byFile['wp-config.php']['CFG-WPCONFIG-TRAILING-CODE'] = $trailing['danger'] ? 'critical' : ($trailing['include'] ? 'high' : 'medium');
        }
    }
    foreach ($samples as $virtual => $sample) {
        $rules = $byFile[$virtual] ?? [];
        $worst = 'none';
        foreach ($rules as $severity) {
            if ($worst === 'none' || $rank[$severity] > $rank[$worst]) {
                $worst = $severity;
            }
        }
        $results[] = ['path' => $sample['relative'], 'virtual' => $virtual, 'kind' => $sample['kind'], 'placement' => placement($virtual), 'size' => $sample['size'], 'worst' => $worst, 'rules' => $rules];
    }
}

$line = function (string $label, array $rows) {
    $n = count($rows);
    $high = count(array_filter($rows, function ($r) {
        return in_array($r['worst'], ['critical', 'high'], true);
    }));
    $shown = count(array_filter($rows, function ($r) {
        return $r['worst'] !== 'none';
    }));
    printf("  %-20s n=%5d  flagged=%5d (%3d%%)  high+=%5d (%3d%%)  silent=%4d\n", $label, $n, $shown, $n ? round(100 * $shown / $n) : 0, $high, $n ? round(100 * $high / $n) : 0, $n - $shown);
};
echo count($results) . " unique samples, {$noise} noise files skipped\n\nBy file type:\n";
foreach (['php', 'php-other-name', 'php-no-tag', 'htaccess', 'ini', 'js', 'html', 'other'] as $kind) {
    $line($kind, array_filter($results, function ($r) use ($kind) {
        return $r['kind'] === $kind;
    }));
}
$php = array_values(array_filter($results, function ($r) {
    return $r['kind'] === 'php';
}));
echo "\nExecutable PHP by location:\n";
$line('all', $php);
foreach (array_keys(array_count_values(array_column($php, 'placement'))) as $place) {
    $line($place, array_filter($php, function ($r) use ($place) {
        return $r['placement'] === $place;
    }));
}
$counts = [];
foreach ($php as $r) {
    foreach (array_keys($r['rules']) as $rule) {
        $counts[$rule] = ($counts[$rule] ?? 0) + 1;
    }
}
arsort($counts);
echo "\nRules on executable PHP:\n";
foreach ($counts as $rule => $count) {
    printf("  %-30s %d\n", $rule, $count);
}
if ($options['json'] !== null) {
    file_put_contents($options['json'], json_encode($results, JSON_PRETTY_PRINT | JSON_INVALID_UTF8_SUBSTITUTE));
}
