<?php

namespace WPTriage;

final class Cli
{
    const VERSION = '0.2.0';

    const USAGE = <<<'TXT'
wptriage: read-only WordPress compromise triage

Usage:
  wptriage scan <path> [options]
  wptriage --version

Options:
  --format=text|json     Output format (default: text)
  --output=<file>        Write the report to a file outside the scanned site
  --min-severity=<s>     Lowest severity to show: info, low, medium, high, critical (default: low)
  --fail-on=<s>          Exit 1 at or above this severity (default: high)
  --level=1|2|3          1 normal (default), 2 strict: full severity for plugins and themes that
                         cannot be verified, 3 paranoid: also weak signals, archives, and files over 5 MB
  --paranoid             Same as --level=3
  --yara                 Also run YARA rules on unverified files (needs yr or yara installed)
  --yara-rules=<path>    Use your own YARA rule file or folder. Implies --yara
  --audit-code           Look for vulnerable code in plugins and themes. Reported separately
  --no-db                Skip the database audit
  --allow-remote-db      Allow connecting to a non-local DB_HOST from wp-config.php
  --db-sqlite=<file>     Audit a SQLite copy of the WordPress tables instead of MySQL
  --since=<YYYY-MM-DD>   List unverified code changed on or after this date
  --no-vulns             Skip the known-vulnerability check
  --offline              Use cached reference data only
  --cache-dir=<dir>      Reference data cache (default: ~/.cache/wptriage)
  --no-color             Disable terminal colors
  --progress             Print status to stderr even when it is not a terminal
  --no-progress          Do not print scan status
  -h, --help             Show this help

Environment:
  WORDFENCE_API_KEY      Free Wordfence Intelligence key for the known-vulnerability check

Exit codes:
  0  No findings at the fail-on level, and the scan was complete
  1  Findings at or above the fail-on level (--audit-code results do not count)
  2  Usage or runtime error
  3  No findings at the fail-on level, but the scan was incomplete

TXT;

    const FLAGS = ['no-db', 'allow-remote-db', 'offline', 'no-vulns', 'no-color', 'progress', 'no-progress', 'help', 'version', 'paranoid', 'yara', 'audit-code'];
    const VALUES = ['format', 'output', 'min-severity', 'fail-on', 'db-sqlite', 'cache-dir', 'since', 'level', 'yara-rules'];

    public function run(array $argv): int
    {
        try {
            return $this->dispatch(array_slice($argv, 1));
        } catch (\Throwable $e) {
            fwrite(STDERR, 'wptriage: ' . Util::clean($e->getMessage(), 400) . "\n");
            return 2;
        }
    }

    private function dispatch(array $args): int
    {
        [$options, $positional] = $this->parse($args);
        if (isset($options['version'])) {
            echo 'wptriage ' . self::VERSION . "\n";
            return 0;
        }
        if (isset($options['help']) || $positional === []) {
            echo self::USAGE;
            return isset($options['help']) ? 0 : 2;
        }
        if ($positional[0] !== 'scan' || count($positional) !== 2) {
            throw new \InvalidArgumentException('Expected: wptriage scan <path>');
        }

        $format = $options['format'] ?? 'text';
        $min = $options['min-severity'] ?? 'low';
        $failOn = $options['fail-on'] ?? 'high';
        if (!in_array($format, ['text', 'json'], true)) {
            throw new \InvalidArgumentException("Unknown format: {$format}");
        }
        foreach ([$min, $failOn] as $severity) {
            if (!isset(Finding::SEVERITIES[$severity])) {
                throw new \InvalidArgumentException("Unknown severity: {$severity}");
            }
        }

        $since = isset($options['since']) ? self::parseDate($options['since']) : null;

        $site = Site::detect($positional[1]);
        $output = $options['output'] ?? null;
        if ($output !== null) {
            $this->assertOutsideSite($output, $site->root);
        }

        $cache = $options['cache-dir'] ?? ((getenv('HOME') ?: sys_get_temp_dir()) . '/.cache/wptriage');
        $this->assertCacheOutsideSite($cache, $site->root);
        $scan = $this->scanOptions($options, $cache, $site->root);
        $client = new ChecksumClient($cache, isset($options['offline']));
        $indicators = Indicators::load(dirname(__DIR__) . '/rules/indicators.json');
        $progress = new Progress(STDERR, Progress::resolveMode(
            function_exists('stream_isatty') && stream_isatty(STDERR),
            getenv('TERM') === false ? null : (string) getenv('TERM'),
            isset($options['progress']),
            isset($options['no-progress']),
            DIRECTORY_SEPARATOR === '\\'
        ));
        try {
            $key = getenv('WORDFENCE_API_KEY');
            $feed = isset($options['no-vulns']) ? null : new VulnerabilityFeed($cache, $key === false ? null : $key, isset($options['offline']));
            $report = (new Scanner($client, $indicators, $progress, $feed, $since, $scan))->scan($site, $this->connector($site, $options));
        } finally {
            $progress->stop();
        }
        $progress->finish($report);

        $color = $output === null && $format === 'text' && !isset($options['no-color'])
            && getenv('NO_COLOR') === false && function_exists('stream_isatty') && stream_isatty(STDOUT);
        $renderer = new Renderer($color);
        $body = $format === 'json' ? $renderer->json($report, $min) : $renderer->text($report, $min);
        if ($output !== null) {
            if (file_put_contents($output, $body) === false) {
                throw new \RuntimeException("Could not write {$output}");
            }
            @chmod($output, 0600);
        } else {
            echo $body;
        }
        return $report->exitCode($failOn);
    }

    private function scanOptions(array $options, string $cache, string $root): Options
    {
        $scan = new Options();
        if (isset($options['level'])) {
            if (!in_array($options['level'], ['1', '2', '3'], true)) {
                throw new \InvalidArgumentException('--level must be 1, 2, or 3');
            }
            $scan->level = (int) $options['level'];
            if (isset($options['paranoid']) && !$scan->paranoid()) {
                throw new \InvalidArgumentException('--paranoid is the same as --level=3, so use only one of them');
            }
        } elseif (isset($options['paranoid'])) {
            $scan->level = Options::PARANOID;
        }
        $scan->audit = isset($options['audit-code']);
        if (isset($options['yara']) || isset($options['yara-rules'])) {
            $rules = null;
            if (isset($options['yara-rules'])) {
                $rules = realpath($options['yara-rules']);
                if ($rules === false || !is_readable($rules)) {
                    throw new \InvalidArgumentException('The YARA rules file or folder could not be read.');
                }
            }
            $scan->yara = new YaraScanner($rules, $cache . '/tmp', null, $root);
        }
        return $scan;
    }

    private static function parseDate(string $value): int
    {
        $date = \DateTimeImmutable::createFromFormat('!Y-m-d', $value, new \DateTimeZone('UTC'));
        if ($date === false || $date->format('Y-m-d') !== $value) {
            throw new \InvalidArgumentException('--since must be a date in YYYY-MM-DD format');
        }
        return $date->getTimestamp();
    }

    private function connector(Site $site, array $options): ?callable
    {
        if (isset($options['no-db'])) {
            return function (Report $report) {
                $report->stats['database'] = 'skipped';
                $report->gap('The database audit was skipped.');
                return null;
            };
        }
        if (isset($options['db-sqlite'])) {
            $file = $options['db-sqlite'];
            return function () use ($file) {
                return new SqliteDatabase($file);
            };
        }
        $allowRemote = isset($options['allow-remote-db']);
        return function (Report $report) use ($site, $allowRemote) {
            foreach (['DB_NAME', 'DB_USER', 'DB_HOST'] as $key) {
                if (!isset($site->config[$key])) {
                    $report->stats['database'] = 'not scanned';
                    $report->gap("{$key} is not a literal value in wp-config.php, so the database was not audited.");
                    return null;
                }
            }
            if (!$allowRemote && !MysqlDatabase::isLocal((string) $site->config['DB_HOST'])) {
                $report->stats['database'] = 'not scanned';
                $report->gap('DB_HOST is not local. Review wp-config.php, then rerun with --allow-remote-db.');
                return null;
            }
            return new MysqlDatabase($site->config);
        };
    }

    private function assertOutsideSite(string $output, string $root): void
    {
        $dir = realpath(dirname($output));
        if ($dir === false) {
            throw new \InvalidArgumentException('The output directory does not exist.');
        }
        if ($dir === $root || strpos($dir . '/', $root . '/') === 0) {
            throw new \InvalidArgumentException('Refusing to write inside the scanned site, because this tool is read-only there.');
        }
        if (is_link($output)) {
            throw new \InvalidArgumentException('Refusing to write the report through a symlink.');
        }
    }

    private function assertCacheOutsideSite(string $cache, string $root): void
    {
        $probe = $cache;
        while (!file_exists($probe) && dirname($probe) !== $probe) {
            $probe = dirname($probe);
        }
        $real = realpath($probe);
        if ($real !== false && ($real === $root || strpos($real . '/', $root . '/') === 0)) {
            throw new \InvalidArgumentException('The cache directory must be outside the scanned site.');
        }
    }

    private function parse(array $args): array
    {
        $options = [];
        $positional = [];
        foreach ($args as $arg) {
            if ($arg === '-h') {
                $options['help'] = true;
            } elseif (strpos($arg, '--') === 0) {
                $parts = explode('=', substr($arg, 2), 2);
                $name = $parts[0];
                if (in_array($name, self::FLAGS, true) && !isset($parts[1])) {
                    $options[$name] = true;
                } elseif (in_array($name, self::VALUES, true) && isset($parts[1]) && $parts[1] !== '') {
                    $options[$name] = $parts[1];
                } else {
                    throw new \InvalidArgumentException("Invalid option: --{$name}");
                }
            } else {
                $positional[] = $arg;
            }
        }
        return [$options, $positional];
    }
}
