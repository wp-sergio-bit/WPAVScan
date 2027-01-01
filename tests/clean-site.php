<?php
// Usage: php tests/clean-site.php <path-to-unmodified-wordpress> [cache-dir]
// Guards against false positives. The site must contain only official, unmodified packages.
// Part 1 needs a full clean scan. Part 2 runs the heuristics on every file, ignoring verification.

namespace WPAVScan\Tests;

use WPAVScan\BehaviorAnalyzer;
use WPAVScan\ChecksumClient;
use WPAVScan\Indicators;
use WPAVScan\JsAnalyzer;
use WPAVScan\Scanner;
use WPAVScan\Site;
use WPAVScan\Util;

spl_autoload_register(function ($class) {
    if (strpos($class, 'WPAVScan\\') === 0 && strpos($class, 'Tests') === false) {
        require dirname(__DIR__) . '/src/' . substr($class, 9) . '.php';
    }
});
ini_set('memory_limit', '2G');

if (!isset($argv[1])) {
    fwrite(STDERR, "Usage: php tests/clean-site.php <wordpress-root> [cache-dir]\n");
    exit(2);
}
$cache = $argv[2] ?? sys_get_temp_dir() . '/wpavscan-clean-site-cache';
$site = Site::detect($argv[1]);
$report = (new Scanner(new ChecksumClient($cache), Indicators::load(dirname(__DIR__) . '/rules/indicators.json')))->scan($site, null);
$findings = $report->findings('low');
echo 'Verified ' . $report->stats['verified'] . ' of ' . $report->stats['files'] . ' files, ' . count($findings) . " findings\n";
foreach (array_slice($findings, 0, 20) as $finding) {
    echo "  {$finding->severity} {$finding->rule} {$finding->path}\n";
}

$php = new BehaviorAnalyzer();
$js = new JsAnalyzer();
$counts = [];
$serious = [];
$iterator = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($site->root, \FilesystemIterator::SKIP_DOTS));
$scanned = 0;
foreach ($iterator as $file) {
    $path = $file->getPathname();
    $isJs = (bool) preg_match('/\.m?js$/i', $path);
    if ($file->isLink() || !$file->isFile() || $file->getSize() > Util::MAX_FILE_BYTES || (!$isJs && !Util::isExecutable($path))) {
        continue;
    }
    $code = (string) file_get_contents($path);
    $scanned++;
    $relative = substr($path, strlen($site->root) + 1);
    foreach ($isJs ? $js->analyze($code) : $php->analyze($code) as $hit) {
        $severity = Util::referenceRoot($relative) !== null && !empty($hit['component_severity']) ? $hit['component_severity'] : $hit['severity'];
        $counts[$hit['rule']][$severity] = ($counts[$hit['rule']][$severity] ?? 0) + 1;
        if ($severity === 'critical' || $severity === 'high') {
            $serious[] = "{$severity} {$hit['rule']} {$relative}:{$hit['line']}";
        }
    }
}
ksort($counts);
echo "\nHeuristics on all {$scanned} files, as if none were verified:\n";
foreach ($counts as $rule => $bySeverity) {
    echo '  ' . str_pad($rule, 28) . json_encode($bySeverity) . "\n";
}
echo count($serious) . " high or critical hits\n";
foreach (array_slice($serious, 0, 60) as $line) {
    echo "  {$line}\n";
}
exit($findings === [] ? 0 : 1);
