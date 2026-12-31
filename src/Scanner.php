<?php

namespace WPTriage;

final class Scanner
{
    const MAX_TIMELINE = 2000;
    const MAX_OVERSIZED_BYTES = 104857600;
    const NOT_CODE = ['woff' => 1, 'woff2' => 1, 'ttf' => 1, 'eot' => 1, 'otf' => 1, 'mp3' => 1, 'mp4' => 1, 'webm' => 1, 'ogg' => 1, 'wav' => 1, 'zip' => 1, 'gz' => 1, 'tgz' => 1, 'tar' => 1, 'bz2' => 1, '7z' => 1, 'rar' => 1, 'pdf' => 1, 'mo' => 1, 'map' => 1, 'css' => 1, 'scss' => 1, 'less' => 1, 'sql' => 1, 'js' => 1, 'mjs' => 1];
    const DOCUMENT = ['txt' => 1, 'md' => 1, 'html' => 1, 'htm' => 1, 'xml' => 1, 'json' => 1, 'log' => 1, 'tpl' => 1, 'twig' => 1, 'svg' => 1, 'csv' => 1, 'po' => 1, 'pot' => 1, 'yml' => 1, 'yaml' => 1, 'rst' => 1, 'stub' => 1, 'dist' => 1];

    private $client;
    private $indicators;
    private $progress;
    private $feed;
    private $since;
    private $options;

    public function __construct(ChecksumClient $client, Indicators $indicators, ?Progress $progress = null, ?VulnerabilityFeed $feed = null, ?int $since = null, ?Options $options = null)
    {
        $this->options = $options ?? new Options();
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
        foreach ([$this->options->yara !== null, $this->options->audit] as $extra) {
            if ($extra) {
                $progress->addStage();
            }
        }

        $progress->stage('Discovering files');
        $files = (new FileWalker())->walk($site->root, $report, $progress);
        $progress->done(Progress::plural(count($files), 'file'));

        $verified = $this->inspect($site, $files, $report);

        if ($this->options->yara !== null) {
            $progress->stage('Running YARA rules');
            $progress->update(null, null, '', true);
            $this->options->yara->scan($files, $verified, $report);
            $progress->done($report->stats['yara']);
        }
        if ($this->options->audit) {
            $progress->stage('Auditing code');
            (new CodeAuditor($report, $progress))->audit($files);
            $progress->done($report->stats['code_audit']);
        }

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
        $report->stats['level'] = $this->options->level;
        $progress = $this->progress;
        $progress->stage('Verifying integrity');
        $verified = (new IntegrityScanner($this->client, $report, $progress))->scan($site, $files);
        $progress->done(number_format(count($verified)) . ' match official releases');

        $progress->stage('Checking locations');
        (new InventoryScanner($report, $progress))->scan($site, $files, $verified);
        (new ExposureScanner($report))->scan($files, $verified);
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
        $weak = $this->options->paranoid() ? new WeakSignalAnalyzer() : null;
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
            if ($weak !== null && preg_match(ArchiveScanner::TYPES, $path) && HiddenPhp::isArchive((string) Util::read($file['abs'], 512))) {
                $this->archive($analyzer, $js, $path, $file, $report);
                continue;
            }
            if ($weak !== null && preg_match(ArchiveScanner::UNSUPPORTED, $path)) {
                $report->gap('Some archives use a format that cannot be opened (rar, 7z, bz2, xz, or a backup plugin format).');
                continue;
            }
            if ($weak !== null && $file['size'] > Util::MAX_FILE_BYTES) {
                $this->oversized($analyzer, $js, $path, $file, $referenced, $report);
                continue;
            }
            if (preg_match('/\.m?js$/i', $path)) {
                if ($file['size'] <= Util::MAX_FILE_BYTES && ($code = Util::read($file['abs'])) !== null) {
                    $report->stats['js_analyzed']++;
                    $this->indicators->matchContent($path, $code, $report);
                    $this->addHits($js->analyze($code), 'javascript', $path, $referenced, $report);
                    $this->hiddenCode($analyzer, $path, $file, $referenced, $report, $code);
                    if ($weak !== null) {
                        $this->addHits($weak->js($code), 'weak-signal', $path, $referenced, $report);
                    }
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
            if ($weak !== null) {
                $this->addHits($weak->php($code), 'weak-signal', $path, $referenced, $report);
            }
        }
        if ($site->configPath !== null && strpos($site->configPath, $site->root . '/') !== 0) {
            $code = Util::read($site->configPath);
            if ($code !== null) {
                $this->analyzeOne($analyzer, $js, '../wp-config.php', $code, $referenced, $report);
            }
        }
    }

    /** Level 3 only: reads a file above the normal limit piece by piece. A pattern split between two pieces may be missed. */
    private function oversized(BehaviorAnalyzer $analyzer, JsAnalyzer $js, string $path, array $file, array $referenced, Report $report): void
    {
        $isJs = (bool) preg_match('/\.m?js$/i', $path);
        $isPhp = Util::isExecutable($path);
        $extension = strtolower((string) pathinfo($path, PATHINFO_EXTENSION));
        if (!$isJs && !$isPhp && isset(self::NOT_CODE[$extension])) {
            $head = (string) Util::read($file['abs'], 512);
            if (HiddenPhp::isArchive($head) || HiddenPhp::isDump($path, $head)) {
                return;
            }
        }
        if ($isPhp) {
            $report->add(new Finding('INV-LARGE-CODE', 'medium', 'inventory', 'Unusually large code file', $path, null, $file['size'] . ' bytes', 'It was analyzed in pieces, so review it manually as well.'));
        }
        if ($file['size'] > self::MAX_OVERSIZED_BYTES) {
            $report->stats['skipped_large']++;
            $report->gap('Some files exceed 100 MB, and only their first 100 MB were analyzed.');
        }
        foreach (Util::windows($file['abs'], self::MAX_OVERSIZED_BYTES) as $piece) {
            $data = $piece['data'];
            if ($isJs) {
                $hits = $js->analyze($data);
            } elseif ($isPhp) {
                $hits = array_merge($analyzer->analyze(($piece['php'] ? '<?php ' : '') . $data, $path), $js->embedded($data));
            } else {
                $found = HiddenPhp::find($data);
                if ($found === null) {
                    continue;
                }
                $hits = HiddenPhp::serious(HiddenPhp::analyze($analyzer, $found, $path));
                if ($hits === [] && (!$found['full'] || isset(self::DOCUMENT[$extension]) || isset(self::NOT_CODE[$extension]))) {
                    continue;
                }
                $report->add(new Finding('INV-HIDDEN-PHP', $hits === [] ? 'medium' : 'high', 'inventory', 'PHP code stored under a non-PHP file name', $path, null, null,
                    'Attackers hide payloads this way and load them with an include or a handler rule.'));
            }
            foreach ($hits as $key => $hit) {
                $hits[$key]['line'] = $hit['line'] === null ? null : $hit['line'] + $piece['line'];
            }
            $this->addHits($hits, $isJs ? 'javascript' : 'behavior', $path, $referenced, $report);
        }
        $report->stats[$isJs ? 'js_analyzed' : 'analyzed']++;
    }

    /**
     * Level 3 only. An archived file cannot run until someone extracts it, and backups hold copies of
     * core and plugins that cannot be verified, so the lower component severity always applies.
     */
    private function archive(BehaviorAnalyzer $analyzer, JsAnalyzer $js, string $path, array $file, Report $report): void
    {
        if ($file['size'] === 0) {
            return;
        }
        $skipped = (new ArchiveScanner())->scan($file['abs'], function (string $name, string $data) use ($analyzer, $js, $path, $report) {
            $entry = $path . '!' . $name;
            if (preg_match('/\.m?js$/i', $name)) {
                $report->stats['js_analyzed']++;
                $hits = $js->analyze($data);
            } elseif (Util::isExecutable($name)) {
                $report->stats['analyzed']++;
                $hits = array_merge($analyzer->analyze($data, $name), $js->embedded($data));
            } elseif (!HiddenPhp::isDump($name, substr($data, 0, 512)) && ($found = HiddenPhp::find($data)) !== null) {
                $hits = HiddenPhp::serious(HiddenPhp::analyze($analyzer, $found, $name));
            } else {
                return;
            }
            foreach ($hits as $hit) {
                $severity = $hit['component_severity'] ?? $hit['severity'];
                $report->add(new Finding($hit['rule'], $severity === 'critical' ? 'high' : $severity, 'archive', $hit['title'], $entry, $hit['line'], $hit['evidence'], $hit['why'] . ' Found inside an archive.'));
            }
        });
        if ($skipped !== []) {
            $report->gap('Some archive contents were not analyzed: ' . implode(', ', array_keys($skipped)) . '.');
        }
    }

    /** PHP stored under another extension can still be run by an include or a handler rule. */
    private function hiddenCode(BehaviorAnalyzer $analyzer, string $path, array $file, array $referenced, Report $report, ?string $data = null): void
    {
        $extension = strtolower((string) pathinfo($path, PATHINFO_EXTENSION));
        // InventoryScanner covers uploads, where any PHP is wrong.
        if (strpos($path, 'wp-content/uploads/') === 0 || $file['size'] > Util::MAX_FILE_BYTES || $file['size'] === 0) {
            return;
        }
        $notCode = isset(self::NOT_CODE[$extension]);
        if ($notCode && $data === null) {
            $head = (string) Util::read($file['abs'], 512);
            if (HiddenPhp::isArchive($head) || HiddenPhp::isDump($path, $head)) {
                return;
            }
        }
        $data = $data ?? Util::read($file['abs']);
        $found = $data === null ? null : HiddenPhp::find($data);
        if ($found === null) {
            return;
        }
        $hits = HiddenPhp::analyze($analyzer, $found, $path);
        $root = Util::referenceRoot($path);
        $serious = false;
        foreach ($hits as $hit) {
            $severity = $this->severity($hit, $root, $referenced);
            $serious = $serious || Finding::SEVERITIES[$severity] >= Finding::SEVERITIES['high'];
        }
        // Documentation often shows PHP examples, and styles and scripts can quote a tag, so those need a serious finding too.
        $document = !$found['full'] || $notCode || isset(self::DOCUMENT[$extension]) || strncmp($data, '#!', 2) === 0 || (bool) preg_match('/(?:[._]example|[._]sample|\.phpt)$/i', $path);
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
        $this->addHits($analyzer->analyze($code, $path), 'behavior', $path, $referenced, $report);
        $this->addHits($js->embedded($code), 'javascript', $path, $referenced, $report);
    }

    private function severity(array $hit, ?string $root, array $referenced): string
    {
        $discount = $root !== null && !isset($referenced[$root]) && !empty($hit['component_severity']);
        // Core without checksums keeps the discount at every level, because it normally does these things.
        if ($this->options->strict() && $root !== 'core/') {
            $discount = false;
        }
        return $discount ? $hit['component_severity'] : $hit['severity'];
    }

    /**
     * Some behavior is normal inside core, a plugin, or a theme but alarming elsewhere. The lower
     * severity applies only when no official reference was available, because a file that fails
     * verification against its release has no such excuse. Level 2 turns the discount off.
     */
    private function addHits(array $hits, string $category, string $path, array $referenced, Report $report): void
    {
        $root = Util::referenceRoot($path);
        foreach ($hits as $hit) {
            $severity = $this->severity($hit, $root, $referenced);
            $report->add(new Finding($hit['rule'], $severity, $hit['category'] ?? $category, $hit['title'], $path, $hit['line'], $hit['evidence'], $hit['why']));
        }
    }
}
