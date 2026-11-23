<?php

namespace WPTriage;

final class Scanner
{
    private $client;
    private $indicators;
    private $progress;

    public function __construct(ChecksumClient $client, Indicators $indicators, ?Progress $progress = null)
    {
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
        return $report;
    }

    private function analyzeCode(Site $site, array $files, array $verified, Report $report): void
    {
        $analyzer = new BehaviorAnalyzer();
        $total = count($files);
        $index = 0;
        foreach ($files as $path => $file) {
            $this->progress->update(++$index, $total, $path);
            if ($file['link']) {
                continue;
            }
            $this->indicators->matchFile($path, $report);
            if (isset($verified[$path]) || !Util::isExecutable($path)) {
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
            $this->analyzeOne($analyzer, $path, $code, $report);
        }
        if ($site->configPath !== null && strpos($site->configPath, $site->root . '/') !== 0) {
            $code = Util::read($site->configPath);
            if ($code !== null) {
                $this->analyzeOne($analyzer, '../wp-config.php', $code, $report);
            }
        }
    }

    private function analyzeOne(BehaviorAnalyzer $analyzer, string $path, string $code, Report $report): void
    {
        $report->stats['analyzed']++;
        $this->indicators->matchContent($path, $code, $report);
        foreach ($analyzer->analyze($code) as $hit) {
            $report->add(new Finding($hit['rule'], $hit['severity'], 'behavior', $hit['title'], $path, $hit['line'], $hit['evidence'], $hit['why']));
        }
    }
}
