<?php

namespace WPTriage;

final class Indicators
{
    private $byType = ['file_name' => [], 'content' => [], 'plugin_version' => [], 'option_name' => []];

    public static function load(string $path): self
    {
        $json = json_decode((string) @file_get_contents($path), true);
        if (!is_array($json) || !is_array($json['indicators'] ?? null)) {
            throw new \RuntimeException("Could not load indicators from {$path}");
        }
        $self = new self();
        foreach ($json['indicators'] as $item) {
            if (isset($self->byType[$item['type'] ?? ''], $item['value'], $item['id'], $item['severity'], Finding::SEVERITIES[$item['severity']])) {
                $self->byType[$item['type']][] = $item;
            }
        }
        return $self;
    }

    public function matchFile(string $path, Report $report): void
    {
        $base = strtolower(basename($path));
        foreach ($this->byType['file_name'] as $item) {
            if ($base === strtolower($item['value'])) {
                $this->report($item, $path, null, $report);
            }
        }
    }

    public function matchContent(string $path, string $data, Report $report): void
    {
        foreach ($this->byType['content'] as $item) {
            $pos = stripos($data, $item['value']);
            if ($pos !== false) {
                $this->report($item, $path, substr_count($data, "\n", 0, $pos) + 1, $report);
            }
        }
    }

    public function matchPlugins(array $plugins, Report $report): void
    {
        foreach ($this->byType['plugin_version'] as $item) {
            $plugin = $plugins[$item['slug'] ?? ''] ?? null;
            if ($plugin !== null && $plugin['version'] === $item['value']) {
                $this->report($item, 'wp-content/plugins/' . $item['slug'], null, $report);
            }
        }
    }

    public function matchOption(string $table, string $name, Report $report): void
    {
        foreach ($this->byType['option_name'] as $item) {
            if ($name === $item['value']) {
                $this->report($item, "db:{$table}/{$name}", null, $report);
            }
        }
    }

    private function report(array $item, string $path, ?int $line, Report $report): void
    {
        $why = trim(($item['note'] ?? '') . ' Source: ' . ($item['source'] ?? 'unknown'));
        $report->add(new Finding($item['id'], $item['severity'], 'indicator', $item['title'] ?? $item['id'], $path, $line, $item['value'], $why));
    }
}
