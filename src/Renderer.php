<?php

namespace WPTriage;

final class Renderer
{
    const COLORS = ['critical' => '1;97;41', 'high' => '1;31', 'medium' => '33', 'low' => '36', 'info' => '2'];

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
        $out[] = "WordPress {$site['wordpress']} ({$site['locale']}), {$site['plugins']} plugins, {$site['themes']} themes";
        $out[] = '';

        $current = null;
        foreach ($report->findings($minSeverity) as $f) {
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

        $counts = $report->counts();
        $out[] = sprintf('Findings: %d critical, %d high, %d medium, %d low, %d info', $counts['critical'], $counts['high'], $counts['medium'], $counts['low'], $counts['info']);
        $out[] = sprintf('Coverage: %d files, %d proven identical to official releases, %d code files analyzed, database %s',
            $stats['files'], $stats['verified'], $stats['analyzed'], $stats['database']);
        if ($stats['unverified_components'] !== []) {
            $out[] = 'No official reference: ' . Util::clean(implode(', ', $stats['unverified_components']), 400);
        }
        foreach ($report->gaps as $gap) {
            $out[] = $this->paint('33', 'Incomplete: ') . $gap;
        }
        $out[] = '';
        $out[] = $this->paint('1', $this->verdict($report));
        return implode("\n", $out) . "\n";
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
