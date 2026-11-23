<?php

namespace WPTriage;

final class Scanner
{
    private $client;
    private $indicators;

    public function __construct(ChecksumClient $client, Indicators $indicators)
    {
        $this->client = $client;
        $this->indicators = $indicators;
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

        $files = (new FileWalker())->walk($site->root, $report);
        $verified = (new IntegrityScanner($this->client, $report))->scan($site, $files);
        (new InventoryScanner($report))->scan($site, $files, $verified);
        $this->indicators->matchPlugins($site->plugins, $report);
        $this->analyzeCode($site, $files, $verified, $report);

        if ($connect !== null) {
            try {
                $db = $connect($report);
                if ($db !== null) {
                    (new DatabaseAuditor($db, $site, $this->indicators, $report))->audit();
                }
            } catch (\Throwable $e) {
                $report->stats['database'] = 'failed';
                $report->gap('Database audit failed: ' . Util::clean($e->getMessage(), 140));
            }
        }
        return $report;
    }

    private function analyzeCode(Site $site, array $files, array $verified, Report $report): void
    {
        $analyzer = new BehaviorAnalyzer();
        foreach ($files as $path => $file) {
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
