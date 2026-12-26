<?php

namespace WPTriage;

/**
 * Runs an installed YARA program on unverified files. wptriage works without it.
 * The program gets a list of files and never a shell command, because file names are attacker-controlled.
 */
final class YaraScanner
{
    const PROGRAMS = ['yr', 'yara'];
    const MAX_FILE_BYTES = 33554432;
    const TIMEOUT = 900;
    const MAX_OUTPUT = 33554432;

    private $rules;
    private $workDir;
    private $program;
    private $bundled;

    /**
     * @param string|null $rules rule file or folder, or null for the bundled PHP webshell rules
     * @param string $workDir private folder outside the scanned site
     * @param string|null $searchPath folders to look for the program in, in PATH format
     */
    public function __construct(?string $rules, string $workDir, ?string $searchPath = null, string $siteRoot = '')
    {
        $this->bundled = $rules === null;
        $this->rules = $rules ?? dirname(__DIR__) . '/rules/yara/webshells-php.yar';
        $this->workDir = $workDir;
        $this->program = self::find($searchPath ?? (string) getenv('PATH'), $siteRoot);
    }

    /** Relative PATH entries and anything inside the scanned site are ignored, since an attacker could plant a program there. */
    public static function find(string $searchPath, string $siteRoot = ''): ?string
    {
        foreach (self::PROGRAMS as $name) {
            foreach (explode(PATH_SEPARATOR, $searchPath) as $dir) {
                $file = $dir === '' || $dir[0] !== '/' ? false : realpath($dir . '/' . $name);
                if ($file !== false && is_file($file) && is_executable($file) && ($siteRoot === '' || strpos($file, $siteRoot . '/') !== 0)) {
                    // The link name decides the option style, and the real path is what runs.
                    return $name . ':' . $file;
                }
            }
        }
        return null;
    }

    public function scan(array $files, array $verified, Report $report): void
    {
        if ($this->program === null) {
            $this->fail($report, 'not run, no program found', 'YARA was requested, but neither yr (YARA-X) nor yara is installed.');
            return;
        }
        if (!function_exists('proc_open')) {
            $this->fail($report, 'not run, proc_open is disabled', 'YARA was requested, but PHP is not allowed to start programs here.');
            return;
        }
        $known = [];
        $skipped = 0;
        foreach ($files as $path => $file) {
            if ($file['link'] || isset($verified[$path]) || $file['size'] === 0) {
                continue;
            }
            if ($file['size'] > self::MAX_FILE_BYTES || preg_match('/[\r\n]/', $file['abs'])) {
                $skipped++;
                continue;
            }
            $known[$file['abs']] = (string) $path;
        }
        if ($skipped > 0) {
            $report->gap(Progress::plural($skipped, 'file') . ' could not be checked with YARA because of the size or name.');
        }
        if ($known === []) {
            $report->stats['yara'] = 'no unverified files to check';
            return;
        }
        $temp = [];
        try {
            $output = $this->run(array_keys($known), $temp);
        } catch (\RuntimeException $e) {
            $this->fail($report, 'failed', 'YARA did not finish: ' . Util::clean($e->getMessage(), 300));
            return;
        } finally {
            foreach ($temp as $file) {
                @unlink($file);
            }
        }
        $matches = $this->report($output, $known, $report);
        $report->stats['yara'] = sprintf('%s checked with %s, %s', Progress::plural(count($known), 'file'),
            $this->bundled ? 'the bundled PHP webshell rules' : 'your rules', $matches === 1 ? '1 match' : number_format($matches) . ' matches');
    }

    private function fail(Report $report, string $status, string $gap): void
    {
        $report->stats['yara'] = $status;
        $report->gap($gap);
    }

    /** @return string[] */
    private function sources(): array
    {
        if (!is_dir($this->rules)) {
            return [$this->rules];
        }
        $found = [];
        foreach (scandir($this->rules) ?: [] as $name) {
            if (preg_match('/\.yara?$/i', $name) && is_file($this->rules . '/' . $name)) {
                $found[] = $this->rules . '/' . $name;
            }
        }
        return $found;
    }

    /** @return string[] rule files, copied out of the PHAR because other programs cannot read inside one */
    private function ruleFiles(array &$temp): array
    {
        if (strpos($this->rules, 'phar://') === 0) {
            return [$this->write((string) file_get_contents($this->rules), $temp)];
        }
        $found = $this->sources();
        if ($found === []) {
            throw new \RuntimeException('no .yar or .yara files in the rules folder');
        }
        return $found;
    }

    private function write(string $data, array &$temp): string
    {
        if (!is_dir($this->workDir)) {
            @mkdir($this->workDir, 0700, true);
        }
        $file = @tempnam($this->workDir, 'yara');
        if ($file === false) {
            throw new \RuntimeException('no temporary file could be created');
        }
        $temp[] = $file;
        // tempnam() silently falls back to the system folder, which could be inside the site.
        if (dirname((string) realpath($file)) !== realpath($this->workDir) || file_put_contents($file, $data) !== strlen($data)) {
            throw new \RuntimeException('no temporary file could be written');
        }
        return $file;
    }

    private function run(array $targets, array &$temp): string
    {
        [$name, $binary] = explode(':', (string) $this->program, 2);
        $rules = $this->ruleFiles($temp);
        $list = $this->write(implode("\n", $targets) . "\n", $temp);
        $out = $this->write('', $temp);
        $err = $this->write('', $temp);
        $command = $name === 'yr'
            ? array_merge([$binary, 'scan', '--disable-warnings', '--relaxed-re-syntax', '--output-format=ndjson', '--timeout=' . self::TIMEOUT, '--scan-list'], $rules, [$list])
            : array_merge([$binary, '--no-warnings', '--timeout=' . self::TIMEOUT, '--scan-list'], $rules, [$list]);
        $process = @proc_open($command, [['file', '/dev/null', 'r'], ['file', $out, 'w'], ['file', $err, 'w']], $pipes, dirname($rules[0]));
        if (!is_resource($process)) {
            throw new \RuntimeException('the program could not be started');
        }
        $deadline = microtime(true) + self::TIMEOUT;
        do {
            usleep(20000);
            $status = proc_get_status($process);
            if ($status['running'] && microtime(true) > $deadline) {
                proc_terminate($process, 9);
                proc_close($process);
                throw new \RuntimeException('it took longer than ' . (self::TIMEOUT / 60) . ' minutes');
            }
        } while ($status['running']);
        proc_close($process);
        if ($status['exitcode'] !== 0) {
            $message = trim((string) preg_replace('/\e\[[\d;]*m/', '', (string) file_get_contents($err, false, null, 0, 600)));
            throw new \RuntimeException($message === '' ? 'exit code ' . $status['exitcode'] : $message);
        }
        return (string) file_get_contents($out, false, null, 0, self::MAX_OUTPUT);
    }

    private function report(string $output, array $known, Report $report): int
    {
        $meta = $this->ruleInfo();
        $matches = 0;
        foreach (explode("\n", $output) as $line) {
            foreach (self::parse($line) as [$rule, $abs]) {
                if (!isset($known[$abs])) {
                    continue;
                }
                $matches++;
                $path = $known[$abs];
                $info = $meta[$rule] ?? [];
                $strong = (int) ($info['score'] ?? 75) >= 65;
                $component = Util::referenceRoot($path) !== null;
                // The rule licence asks for the author's name in every message based on a match.
                $credit = 'Rule author: ' . ($info['author'] ?? 'not stated') . (isset($info['reference']) && preg_match('#^https?://#', $info['reference']) ? ', ' . $info['reference'] : '');
                $report->add(new Finding('YARA-' . $rule, $strong && !($component && !$report->strict()) ? 'high' : 'medium', 'yara', 'File matches a YARA rule', $path, null,
                    Util::clean($info['description'] ?? $rule, 170), $credit . ($this->bundled ? ', from signature-base (DRL 1.1).' : '.')));
            }
        }
        return $matches;
    }

    /** @return array<int,array{0:string,1:string}> pairs of rule name and absolute file path */
    public static function parse(string $line): array
    {
        if ($line === '') {
            return [];
        }
        if ($line[0] === '{') {
            $data = json_decode($line, true);
            $out = [];
            foreach (is_array($data) && is_string($data['path'] ?? null) ? ($data['rules'] ?? []) : [] as $rule) {
                if (is_string($rule['identifier'] ?? null)) {
                    $out[] = [$rule['identifier'], $data['path']];
                }
            }
            return $out;
        }
        return preg_match('/^(\w+) (\/.*)$/', $line, $m) ? [[$m[1], $m[2]]] : [];
    }

    /** @return array<string,array<string,string>> */
    private function ruleInfo(): array
    {
        $out = [];
        foreach ($this->sources() as $file) {
            $text = (string) @file_get_contents($file);
            if (!preg_match_all('/^[ \t]*(?:(?:private|global)\s+)*rule\s+(\w+)[^{]*\{\s*meta\s*:(.*?)^\s*(?:strings|condition)\s*:/ms', $text, $rules, PREG_SET_ORDER)) {
                continue;
            }
            foreach ($rules as [, $name, $meta]) {
                if (preg_match_all('/^\s*(author|description|reference|score)\s*=\s*(?:"((?:[^"\\\\]|\\\\.)*)"|(\d+))/m', $meta, $pairs, PREG_SET_ORDER)) {
                    foreach ($pairs as $pair) {
                        $out[$name] = ($out[$name] ?? []) + [$pair[1] => stripslashes($pair[2]) . ($pair[3] ?? '')];
                    }
                }
            }
        }
        return $out;
    }
}
