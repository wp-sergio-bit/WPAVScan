<?php

namespace WPAVScan;

final class Report
{
    /** @var Finding[] */
    private $findings = [];
    /** @var Finding[] Weaknesses found by --audit-code. They say nothing about whether the site was hacked. */
    private $audit = [];
    private $seen = [];
    /** @var string[] Reasons the scan did not cover everything. */
    public $gaps = [];
    public $stats = [
        'files' => 0,
        'verified' => 0,
        'analyzed' => 0,
        'js_analyzed' => 0,
        'skipped_large' => 0,
        'unreadable' => 0,
        'unverified_components' => [],
        'reference_unavailable' => [],
        'database' => 'not scanned',
        'vulnerabilities' => 'not checked',
        'level' => 1,
        'yara' => 'not used',
        'code_audit' => 'not used',
    ];
    public $site = [];
    /** @var array<int,array{path:string,changed:string,modified:string,severity:?string}> */
    public $timeline = [];
    public $since = null;
    /** @var string[] Hosts this site is known to use, for spotting foreign URLs. */
    public $siteHosts = [];

    public function add(Finding $finding): void
    {
        $key = $finding->rule . '|' . $finding->path . '|' . $finding->line;
        if (isset($this->seen[$key])) {
            return;
        }
        $this->seen[$key] = true;
        if ($finding->category === Finding::AUDIT) {
            $this->audit[] = $finding;
        } else {
            $this->findings[] = $finding;
        }
    }

    public function strict(): bool
    {
        return $this->stats['level'] >= Options::STRICT;
    }

    public function gap(string $reason): void
    {
        $reason = Util::clean($reason, 500);
        if (!in_array($reason, $this->gaps, true)) {
            $this->gaps[] = $reason;
        }
    }

    /** @return Finding[] sorted most severe first */
    public function findings(string $minSeverity = 'info'): array
    {
        return self::ranked($this->findings, $minSeverity);
    }

    /** @return Finding[] vulnerable code, kept apart so it never affects the verdict or the exit code */
    public function auditFindings(string $minSeverity = 'info'): array
    {
        return self::ranked($this->audit, $minSeverity);
    }

    private static function ranked(array $findings, string $minSeverity): array
    {
        $min = Finding::SEVERITIES[$minSeverity];
        $out = array_values(array_filter($findings, function (Finding $f) use ($min) {
            return $f->rank() >= $min;
        }));
        usort($out, function (Finding $a, Finding $b) {
            return [$b->rank(), $a->path, (int) $a->line, $a->rule] <=> [$a->rank(), $b->path, (int) $b->line, $b->rule];
        });
        return $out;
    }

    public function counts(): array
    {
        $counts = array_fill_keys(array_keys(Finding::SEVERITIES), 0);
        foreach ($this->findings as $f) {
            $counts[$f->severity]++;
        }
        return $counts;
    }

    public function findingCount(): int
    {
        return count($this->findings);
    }

    public function isComplete(): bool
    {
        return $this->gaps === [];
    }

    public function exitCode(string $failOn): int
    {
        if ($this->findings($failOn) !== []) {
            return 1;
        }
        return $this->isComplete() ? 0 : 3;
    }

    public function toArray(string $minSeverity): array
    {
        return [
            'tool' => ['name' => 'wpavscan', 'version' => Cli::VERSION],
            'site' => $this->site,
            'complete' => $this->isComplete(),
            'gaps' => $this->gaps,
            'stats' => $this->stats,
            'counts' => $this->counts(),
            'since' => $this->since,
            'timeline' => $this->timeline,
            'findings' => array_map(function (Finding $f) {
                return $f->toArray();
            }, $this->findings($minSeverity)),
            'code_audit' => array_map(function (Finding $f) {
                return $f->toArray();
            }, $this->auditFindings($minSeverity)),
        ];
    }
}
