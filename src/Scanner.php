<?php

namespace WPTriage;

final class Scanner
{
    const MAX_TIMELINE = 2000;

    private $client;
    private $indicators;
    private $progress;
    private $feed;
    private $since;

    public function __construct(ChecksumClient $client, Indicators $indicators, ?Progress $progress = null, ?VulnerabilityFeed $feed = null, ?int $since = null)
    {
        $this->feed = $feed;
        $this->since = $since;
        $this->client = $client;
        $this->indicators = $indicators;
        $this->progress = $progress ?? Progress::off();
    }

    /** @param callable|null $connect returns a Database, or null to skip the database */
    public function scan(Site $site, ?callable $connect): Report
    {
        $report = new Report();
        $report->site = [
            'root' => $site->root,
            'wordpress' => $site->version,
            'locale' => $site->locale,
            'plugins' => count($site->plugins),
            'themes' => count($site->themes),
        ];

        $progress = $this->progress;
        $progress->watch($report);

        $progress->stage('Discovering files');
        $files = (new FileWalker())->walk($site->root, $report, $progress);
        $progress->done(Progress::plural(count($files), 'file'));

        $progress->stage('Verifying integrity');
        $verified = (new IntegrityScanner($this->client, $report, $progress))->scan($site, $files);
        $progress->done(number_format(count($verified)) . ' match official releases');

        $progress->stage('Checking locations');
        (new InventoryScanner($report, $progress))->scan($site, $files, $verified);
        $this->indicators->matchPlugins($site->plugins, $report);
        $progress->done(Progress::plural(count($files), 'file') . ' checked');

        $progress->stage('Analyzing code');
        $this->analyzeCode($site, $files, $verified, $report);
        $progress->done(Progress::plural($report->stats['analyzed'], 'file') . ' analyzed');

        $progress->stage('Known vulnerabilities');
        if ($this->feed !== null) {
            try {
                $progress->update(null, null, 'Wordfence feed', true);
                $this->feed->check($site, $report);
            } catch (\Throwable $e) {
                $report->stats['vulnerabilities'] = 'not checked (' . Util::clean($e->getMessage(), 120) . ')';
            }
        } else {
            $report->stats['vulnerabilities'] = 'skipped';
        }
        $progress->done((string) $report->stats['vulnerabilities']);

        $progress->stage('Auditing database');
        if ($connect !== null) {
            try {
                $progress->update(null, null, 'connecting', true);
                $db = $connect($report);
                if ($db !== null) {
                    (new DatabaseAuditor($db, $site, $this->indicators, $report, 30, null, $progress))->audit();
                }
            } catch (\Throwable $e) {
                $report->stats['database'] = 'failed';
                $report->gap('Database audit failed: ' . Util::clean($e->getMessage(), 140));
            }
        }
        $progress->done((string) $report->stats['database']);

        $config = new ConfigAuditor($report);
        $config->wpConfig($site);
        $config->publicFiles($site, $files, $verified);
        $this->timeline($files, $verified, $report);
        return $report;
    }

    /** Orders flagged files by change time, plus all unverified code changed since --since. */
    private function timeline(array $files, array $verified, Report $report): void
    {
        $worst = [];
        foreach ($report->findings('low') as $finding) {
            if (isset($files[$finding->path]) && !isset($worst[$finding->path])) {
                $worst[$finding->path] = $finding->severity;
            }
        }
        $since = $this->since;
        $entries = [];
        foreach ($files as $path => $file) {
            if ($file['link']) {
                continue;
            }
            $changed = max($file['mtime'], $file['ctime']);
            if ($since !== null) {
                $relevant = !isset($verified[$path]) && (isset($worst[$path]) || Util::isExecutable($path) || preg_match('/(?:\.js|\.htaccess|\.user\.ini)$/i', $path));
                if (!$relevant || $changed < $since) {
                    continue;
                }
            } elseif (!isset($worst[$path])) {
                continue;
            }
            $entries[] = [$changed, $path, $file['mtime'], $worst[$path] ?? null];
        }
        usort($entries, function ($a, $b) {
            return [$b[0], $a[1]] <=> [$a[0], $b[1]];
        });
        $report->since = $since === null ? null : gmdate('Y-m-d', $since);
        foreach (array_slice($entries, 0, self::MAX_TIMELINE) as [$changed, $path, $modified, $severity]) {
            $report->timeline[] = ['path' => $path, 'changed' => gmdate('Y-m-d H:i', $changed), 'modified' => gmdate('Y-m-d H:i', $modified), 'severity' => $severity];
        }
    }

    private function analyzeCode(Site $site, array $files, array $verified, Report $report): void
    {
        $analyzer = new BehaviorAnalyzer();
        $js = new JsAnalyzer();
        $referenced = [];
        foreach ($verified as $path => $true) {
            $root = Util::referenceRoot($path);
            if ($root !== null) {
                $referenced[$root] = true;
            }
        }
        $total = count($files);
        $index = 0;
        foreach ($files as $path => $file) {
            $this->progress->update(++$index, $total, $path);
            if ($file['link']) {
                continue;
            }
            $this->indicators->matchFile($path, $report);
            if (isset($verified[$path])) {
                continue;
            }
            if (preg_match('/\.m?js$/i', $path)) {
                if ($file['size'] <= Util::MAX_FILE_BYTES && ($code = Util::read($file['abs'])) !== null) {
                    $report->stats['js_analyzed']++;
                    $this->indicators->matchContent($path, $code, $report);
                    $this->addHits($js->analyze($code), 'javascript', $path, $referenced, $report);
                }
                continue;
            }
            if (!Util::isExecutable($path)) {
                continue;
            }
            if ($file['size'] > Util::MAX_FILE_BYTES) {
                $report->stats['skipped_large']++;
                $report->gap('Some code files exceed the 5 MB analysis limit and were not analyzed.');
                $report->add(new Finding('INV-LARGE-CODE', 'medium', 'inventory', 'Code file too large to analyze', $path, null, $file['size'] . ' bytes', 'Review this file manually.'));
                continue;
            }
            $code = Util::read($file['abs']);
            if ($code === null) {
                continue;
            }
            $this->analyzeOne($analyzer, $js, $path, $code, $referenced, $report);
        }
        if ($site->configPath !== null && strpos($site->configPath, $site->root . '/') !== 0) {
            $code = Util::read($site->configPath);
            if ($code !== null) {
                $this->analyzeOne($analyzer, $js, '../wp-config.php', $code, $referenced, $report);
            }
        }
    }

    private function analyzeOne(BehaviorAnalyzer $analyzer, JsAnalyzer $js, string $path, string $code, array $referenced, Report $report): void
    {
        $report->stats['analyzed']++;
        $this->indicators->matchContent($path, $code, $report);
        $this->addHits($analyzer->analyze($code), 'behavior', $path, $referenced, $report);
        $this->addHits($js->miner($code), 'javascript', $path, $referenced, $report);
    }

    /**
     * Some behavior is normal inside core, a plugin, or a theme but alarming elsewhere. The lower
     * severity applies only when no official reference was available, because a file that fails
     * verification against its release has no such excuse.
     */
    private function addHits(array $hits, string $category, string $path, array $referenced, Report $report): void
    {
        $root = Util::referenceRoot($path);
        foreach ($hits as $hit) {
            $severity = $root !== null && !isset($referenced[$root]) && !empty($hit['component_severity']) ? $hit['component_severity'] : $hit['severity'];
            $report->add(new Finding($hit['rule'], $severity, $category, $hit['title'], $path, $hit['line'], $hit['evidence'], $hit['why']));
        }
    }
}
