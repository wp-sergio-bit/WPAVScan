<?php

namespace WPAVScan;

final class Finding
{
    const SEVERITIES = ['critical' => 4, 'high' => 3, 'medium' => 2, 'low' => 1, 'info' => 0];
    /** Category of --audit-code results. Report keeps these apart from signs of compromise. */
    const AUDIT = 'code-audit';

    public $rule;
    public $severity;
    public $category;
    public $title;
    public $path;
    public $line;
    public $evidence;
    public $why;

    public function __construct(
        string $rule,
        string $severity,
        string $category,
        string $title,
        string $path,
        ?int $line = null,
        ?string $evidence = null,
        string $why = ''
    ) {
        $this->rule = $rule;
        $this->severity = $severity;
        $this->category = $category;
        $this->title = Util::clean($title, 240);
        $this->path = $path;
        $this->line = $line;
        $this->evidence = $evidence === null ? null : Util::clean($evidence);
        $this->why = Util::clean($why, 500);
    }

    public function rank(): int
    {
        return self::SEVERITIES[$this->severity];
    }

    public function toArray(): array
    {
        return [
            'rule' => $this->rule,
            'severity' => $this->severity,
            'category' => $this->category,
            'title' => $this->title,
            'path' => $this->path,
            'line' => $this->line,
            'evidence' => $this->evidence,
            'why' => $this->why,
        ];
    }
}
