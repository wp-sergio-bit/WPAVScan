<?php

namespace WPTriage;

final class Renderer
{
    const COLORS = ['critical' => '1;97;41', 'high' => '1;31', 'medium' => '33', 'low' => '36', 'info' => '2'];

    const TIMELINE_FLAGGED = 15;
    const TIMELINE_SINCE = 50;

    private $color;

    public function __construct(bool $color)
    {
        $this->color = $color;
    }

    public function text(Report $report, string $minSeverity): string
    {
        $site = $report->site;
        $stats = $report->stats;
        $out = [];
        $out[] = $this->paint('1', 'wptriage ' . Cli::VERSION) . '  ' . Util::clean((string) $site['root'], 200);
        $out[] = 'WordPress ' . Util::clean((string) $site['wordpress'], 40) . ' (' . Util::clean((string) $site['locale'], 20) . "), {$site['plugins']} plugins, {$site['themes']} themes";
        $out[] = '';

        $this->findings($report->findings($minSeverity), $out);
        $this->timeline($report, $out);

        $audit = $report->auditFindings($minSeverity);
        if ($audit !== []) {
            $out[] = $this->paint('1', 'Vulnerable code (possible weaknesses, not signs of compromise)');
            $this->findings($audit, $out);
        }

        $counts = $report->counts();
        $out[] = sprintf('Findings: %d critical, %d high, %d medium, %d low, %d info', $counts['critical'], $counts['high'], $counts['medium'], $counts['low'], $counts['info']);
        $out[] = sprintf('Coverage: %d files, %d proven identical to official releases, %d code and %d JavaScript files analyzed, database %s',
            $stats['files'], $stats['verified'], $stats['analyzed'], $stats['js_analyzed'], $stats['database']);
        $out[] = 'Known vulnerabilities: ' . $stats['vulnerabilities'];
        if ($stats['level'] > 1) {
            $out[] = 'Level: ' . ($stats['level'] === 2 ? '2 (strict)' : '3 (paranoid), weak signals often have an innocent explanation');
        }
        if ($stats['yara'] !== 'not used') {
            $out[] = 'YARA: ' . $stats['yara'];
        }
        if ($stats['code_audit'] !== 'not used') {
            $out[] = 'Code audit: ' . $stats['code_audit'];
        }
        if ($stats['unverified_components'] !== []) {
            $out[] = 'No public reference (premium or custom, behavior-checked only): ' . Util::clean(implode(', ', $stats['unverified_components']), 4000);
        }
        if ($stats['reference_unavailable'] !== []) {
            $out[] = 'Reference download failed: ' . Util::clean(implode(', ', $stats['reference_unavailable']), 4000);
        }
        foreach ($report->gaps as $gap) {
            $out[] = $this->paint('33', 'Incomplete: ') . $gap;
        }
        $out[] = '';
        $out[] = $this->paint('1', $this->verdict($report));
        return implode("\n", $out) . "\n";
    }

    /** @param Finding[] $findings */
    private function findings(array $findings, array &$out): void
    {
        $current = null;
        foreach ($findings as $f) {
            if ($f->severity !== $current) {
                $current = $f->severity;
                $out[] = $this->paint(self::COLORS[$current], ' ' . strtoupper($current) . ' ');
            }
            $where = Util::clean($f->path, 240) . ($f->line ? ':' . $f->line : '');
            $out[] = "  {$where}";
            $out[] = "    {$f->title} [{$f->rule}]";
            if ($f->evidence !== null && $f->evidence !== '') {
                $out[] = '    > ' . $f->evidence;
            }
            if ($f->why !== '') {
                $out[] = '    ' . $this->paint('2', $f->why);
            }
        }
        if ($current !== null) {
            $out[] = '';
        }
    }

    private function timeline(Report $report, array &$out): void
    {
        if ($report->timeline === []) {
            return;
        }
        $limit = $report->since === null ? self::TIMELINE_FLAGGED : self::TIMELINE_SINCE;
        $out[] = $this->paint('1', $report->since === null ? 'Most recently changed flagged files' : "Files changed since {$report->since}");
        foreach (array_slice($report->timeline, 0, $limit) as $entry) {
            $out[] = sprintf('  %s  %-8s  %s', $entry['changed'], $entry['severity'] ?? '-', Util::clean($entry['path'], 200));
        }
        if (count($report->timeline) > $limit) {
            $out[] = '  ... and ' . (count($report->timeline) - $limit) . ' more in the JSON report';
        }
        $out[] = '  Dates can be forged, and a restored or copied site may show the copy date.';
        $out[] = '';
    }

    public function json(Report $report, string $minSeverity): string
    {
        return json_encode($report->toArray($minSeverity), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE) . "\n";
    }

    private function verdict(Report $report): string
    {
        $counts = $report->counts();
        if ($counts['critical'] > 0) {
            return 'Verdict: strong signs of compromise. Preserve evidence before changing anything.';
        }
        if ($counts['high'] > 0) {
            return 'Verdict: suspicious. Review the high-severity findings.';
        }
        if (!$report->isComplete()) {
            return 'Verdict: inconclusive. The scan was incomplete, so this is not a clean result.';
        }
        if ($counts['medium'] > 0) {
            return 'Verdict: review needed. Medium findings may be legitimate.';
        }
        return 'Verdict: no significant findings. This does not prove the site is clean.';
    }

    private function paint(string $code, string $text): string
    {
        return $this->color ? "\033[{$code}m{$text}\033[0m" : $text;
    }
}
