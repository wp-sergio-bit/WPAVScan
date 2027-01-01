<?php

namespace WPAVScan;

/** Reports scan status on stderr, so stdout stays reserved for the report. */
final class Progress
{
    const OFF = 'off';
    const LIVE = 'live';
    const PLAIN = 'plain';

    const STAGES = 6;
    const LIVE_INTERVAL = 0.1;
    const PLAIN_INTERVAL = 10.0;
    const LABEL_WIDTH = 21;
    const BAR_WIDTH = 20;
    const DETAIL_WIDTH = 60;
    const SPINNER = ['|', '/', '-', '\\'];

    private $stream;
    private $mode;
    private $report;
    private $stage = 0;
    private $total = self::STAGES;
    private $label = '';
    private $active = false;
    private $lineShown = false;
    private $spin = 0;
    private $started;
    private $stageStarted;
    private $lastWrite = 0.0;

    /** @param resource|null $stream */
    public function __construct($stream, string $mode)
    {
        $this->stream = $stream;
        $this->mode = $stream === null ? self::OFF : $mode;
        $this->started = microtime(true);
        $this->stageStarted = $this->started;
    }

    public static function off(): self
    {
        return new self(null, self::OFF);
    }

    /** Live in a capable terminal. Silent when redirected, unless explicitly requested. */
    public static function resolveMode(bool $isTty, ?string $term, bool $force, bool $disable, bool $windows = false): string
    {
        if ($disable) {
            return self::OFF;
        }
        if ($isTty) {
            return $term === 'dumb' || $windows ? self::PLAIN : self::LIVE;
        }
        return $force ? self::PLAIN : self::OFF;
    }

    public function watch(Report $report): void
    {
        $this->report = $report;
    }

    /** Optional checks add their own stages. */
    public function addStage(): void
    {
        $this->total++;
    }

    public function stage(string $label): void
    {
        if ($this->mode === self::OFF) {
            return;
        }
        if ($this->active) {
            $this->done('');
        }
        $this->stage++;
        $this->label = $label;
        $this->active = true;
        $this->stageStarted = microtime(true);
        $this->lastWrite = 0.0;
        if ($this->mode === self::PLAIN) {
            $this->write($this->prefix() . "started\n");
        } else {
            $this->update(null, null, '', true);
        }
    }

    /** Throttled, so it is safe to call once per file. Use $force before a slow operation. */
    public function update(?int $done, ?int $total, string $detail = '', bool $force = false): void
    {
        if ($this->mode === self::OFF || !$this->active) {
            return;
        }
        $now = microtime(true);
        if ($this->mode === self::PLAIN) {
            if ($now - max($this->lastWrite, $this->stageStarted) >= self::PLAIN_INTERVAL) {
                $this->lastWrite = $now;
                $this->write($this->prefix() . trim($this->measure($done, $total, false) . '  ' . self::format($now - $this->stageStarted)) . "\n");
            }
            return;
        }
        if (!$force && $now - $this->lastWrite < self::LIVE_INTERVAL) {
            return;
        }
        $this->lastWrite = $now;
        $this->spin = ($this->spin + 1) % count(self::SPINNER);
        $parts = [$this->measure($done, $total, true)];
        if ($this->report !== null && $this->report->findingCount() > 0) {
            $parts[] = self::plural($this->report->findingCount(), 'finding');
        }
        $parts[] = self::format($now - $this->stageStarted);
        if ($detail !== '') {
            $parts[] = self::safeDetail($detail);
        }
        // Autowrap is off while drawing, so a long line is clipped instead of scrolling the terminal.
        $this->write("\r\033[?7l" . $this->prefix() . implode('  ', array_filter($parts, 'strlen')) . "\033[K\033[?7h");
        $this->lineShown = true;
    }

    public function done(string $summary): void
    {
        if ($this->mode === self::OFF || !$this->active) {
            return;
        }
        $this->clearLine();
        $elapsed = self::format(microtime(true) - $this->stageStarted);
        $this->write($this->prefix() . ($summary === '' ? '' : $summary . '  ') . $elapsed . "\n");
        $this->active = false;
    }

    /** Removes any partial live line. Safe to call more than once, including after an error. */
    public function stop(): void
    {
        if ($this->mode !== self::OFF) {
            $this->clearLine();
        }
        $this->active = false;
    }

    public function finish(Report $report): void
    {
        if ($this->mode === self::OFF) {
            return;
        }
        $this->stop();
        $status = $report->isComplete() ? 'complete' : 'incomplete, ' . self::plural(count($report->gaps), 'gap');
        $this->write(sprintf(
            "Scan finished in %s: %s (%s)\n\n",
            self::format(microtime(true) - $this->started),
            self::plural($report->findingCount(), 'finding'),
            $status
        ));
    }

    public static function plural(int $count, string $noun): string
    {
        return number_format($count) . ' ' . $noun . ($count === 1 ? '' : 's');
    }

    /** File names are attacker-controlled, so only printable ASCII reaches the status line. */
    public static function safeDetail(string $text): string
    {
        $text = (string) preg_replace('/[^\x20-\x7E]/', '?', $text);
        if (strlen($text) > self::DETAIL_WIDTH) {
            $text = '...' . substr($text, -(self::DETAIL_WIDTH - 3));
        }
        return $text;
    }

    private function measure(?int $done, ?int $total, bool $graphic): string
    {
        if ($total !== null && $total > 0) {
            $done = min((int) $done, $total);
            $percent = (int) floor($done * 100 / $total);
            $counts = sprintf('%3d%%  %s/%s', $percent, number_format($done), number_format($total));
            if (!$graphic) {
                return $counts;
            }
            $filled = (int) floor($done * self::BAR_WIDTH / $total);
            return '[' . str_repeat('#', $filled) . str_repeat('-', self::BAR_WIDTH - $filled) . '] ' . $counts;
        }
        $count = $done === null ? '' : number_format($done);
        return $graphic ? trim(self::SPINNER[$this->spin] . ' ' . $count) : $count;
    }

    private function prefix(): string
    {
        return sprintf('[%d/%d] %-' . self::LABEL_WIDTH . 's ', $this->stage, $this->total, $this->label);
    }

    private function clearLine(): void
    {
        if ($this->lineShown) {
            $this->write("\r\033[K");
            $this->lineShown = false;
        }
    }

    private function write(string $text): void
    {
        @fwrite($this->stream, $text);
    }

    private static function format(float $seconds): string
    {
        if ($seconds < 60) {
            return sprintf('%.1fs', $seconds);
        }
        $whole = (int) $seconds;
        return sprintf('%dm%02ds', intdiv($whole, 60), $whole % 60);
    }
}
