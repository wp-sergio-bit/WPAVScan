<?php

namespace WPTriage;

final class Scanner
{
    const MAX_TIMELINE = 2000;
    const NOT_CODE = ['woff' => 1, 'woff2' => 1, 'ttf' => 1, 'eot' => 1, 'otf' => 1, 'mp3' => 1, 'mp4' => 1, 'webm' => 1, 'ogg' => 1, 'wav' => 1, 'zip' => 1, 'gz' => 1, 'tgz' => 1, 'tar' => 1, 'bz2' => 1, '7z' => 1, 'rar' => 1, 'pdf' => 1, 'mo' => 1, 'map' => 1, 'css' => 1, 'scss' => 1, 'less' => 1, 'sql' => 1, 'js' => 1, 'mjs' => 1];
    const DOCUMENT = ['txt' => 1, 'md' => 1, 'html' => 1, 'htm' => 1, 'xml' => 1, 'json' => 1, 'log' => 1, 'tpl' => 1, 'twig' => 1, 'svg' => 1, 'csv' => 1, 'po' => 1, 'pot' => 1, 'yml' => 1, 'yaml' => 1, 'rst' => 1, 'stub' => 1, 'dist' => 1];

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

        $verified = $this->inspect($site, $files, $report);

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

    /**
     * Runs the integrity, location, and code stages on a list of files.
     *
     * @return array<string,bool> files proven identical to an official release
     */
    public function inspect(Site $site, array $files, Report $report): array
    {
        $progress = $this->progress;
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
        return $verified;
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
                $this->hiddenCode($analyzer, $path, $file, $referenced, $report);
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

    /** PHP stored under another extension can still be run by an include or a handler rule. */
    private function hiddenCode(BehaviorAnalyzer $analyzer, string $path, array $file, array $referenced, Report $report): void
    {
        $extension = strtolower((string) pathinfo($path, PATHINFO_EXTENSION));
        if (strpos($path, 'wp-content/uploads/') === 0 || isset(self::NOT_CODE[$extension]) || $file['size'] > Util::MAX_FILE_BYTES || $file['size'] === 0) {
            return;
        }
        $data = Util::read($file['abs']);
        if ($data === null || stripos($data, '<?php') === false) {
            return;
        }
        $hits = $analyzer->analyze($data);
        $root = Util::referenceRoot($path);
        $serious = false;
        foreach ($hits as $hit) {
            $severity = $root !== null && !isset($referenced[$root]) && !empty($hit['component_severity']) ? $hit['component_severity'] : $hit['severity'];
            $serious = $serious || Finding::SEVERITIES[$severity] >= Finding::SEVERITIES['high'];
        }
        // Documentation often shows PHP examples, so those formats need a serious finding too.
        $document = isset(self::DOCUMENT[$extension]) || strncmp($data, '#!', 2) === 0 || (bool) preg_match('/(?:[._]example|[._]sample|\.phpt)$/i', $path);
        if ($serious || !$document) {
            $this->addHits($hits, 'behavior', $path, $referenced, $report);
            $report->add(new Finding('INV-HIDDEN-PHP', $serious ? 'high' : 'medium', 'inventory', 'PHP code stored under a non-PHP file name', $path, null, null,
                'Attackers hide payloads this way and load them with an include or a handler rule.'));
        }
    }

    private function analyzeOne(BehaviorAnalyzer $analyzer, JsAnalyzer $js, string $path, string $code, array $referenced, Report $report): void
    {
        $report->stats['analyzed']++;
        $this->indicators->matchContent($path, $code, $report);
        $this->addHits($analyzer->analyze($code), 'behavior', $path, $referenced, $report);
        $this->addHits($js->embedded($code), 'javascript', $path, $referenced, $report);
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
            $report->add(new Finding($hit['rule'], $severity, $hit['category'] ?? $category, $hit['title'], $path, $hit['line'], $hit['evidence'], $hit['why']));
        }
    }
}
