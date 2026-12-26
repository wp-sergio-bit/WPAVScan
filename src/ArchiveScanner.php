<?php

namespace WPTriage;

/**
 * Reads code inside zip, tar, and gzip files without extracting anything to disk.
 * Every size is capped, because an archive on a hacked site may be built to exhaust memory.
 */
final class ArchiveScanner
{
    const TYPES = '/\.(?:zip|tar|tgz|tar\.gz|gz)$/i';
    const UNSUPPORTED = '/\.(?:rar|7z|bz2|tbz2?|xz|wpress|daf)$/i';
    const MAX_ENTRIES = 20000;
    const MAX_ENTRY_BYTES = Util::MAX_FILE_BYTES;
    const MAX_TOTAL_BYTES = 268435456;
    const MAX_RATIO = 200;
    const RATIO_FLOOR = 1048576;
    const BLOCK = 512;

    /** @var array<string,int> why entries were skipped */
    private $skipped = [];
    private $budget = 0;

    /**
     * @param callable $visit receives (string $name, string $data) for every entry that may hold code
     * @return array<string,int> skipped entries by reason, empty when everything was read
     */
    public function scan(string $abs, callable $visit): array
    {
        $this->skipped = [];
        $this->budget = self::MAX_TOTAL_BYTES;
        $head = (string) Util::read($abs, 4);
        if ($head === "PK\x03\x04") {
            $this->zip($abs, $visit);
        } elseif ($head === "PK\x05\x06") {
            return [];
        } elseif (strncmp($head, "\x1F\x8B", 2) === 0 || preg_match('/\.tar$/i', $abs)) {
            $this->stream($abs, $visit);
        } else {
            $this->skip('unreadable');
        }
        return $this->skipped;
    }

    /** Other file types are never read, so a backup full of photos stays fast. */
    private static function wanted(string $name): bool
    {
        return Util::isExecutable($name) || (bool) preg_match('/\.(?:m?js|htaccess|ico|gif|jpe?g|png|txt|suspected|bak|old)$|(?:^|\/)[^.\/]+$/i', $name);
    }

    private function skip(string $reason): void
    {
        $this->skipped[$reason] = ($this->skipped[$reason] ?? 0) + 1;
    }

    private function zip(string $abs, callable $visit): void
    {
        if (!class_exists('ZipArchive')) {
            $this->skip('no zip extension');
            return;
        }
        $zip = new \ZipArchive();
        if ($zip->open($abs) !== true) {
            $this->skip('unreadable');
            return;
        }
        for ($i = 0; $i < $zip->numFiles; $i++) {
            if ($i >= self::MAX_ENTRIES) {
                $this->skip('too many entries');
                break;
            }
            $stat = $zip->statIndex($i);
            if ($stat === false) {
                $this->skip('unreadable');
                continue;
            }
            $name = (string) $stat['name'];
            if (preg_match(self::TYPES, $name)) {
                $this->skip('nested archive');
                continue;
            }
            if ($stat['size'] === 0 || !self::wanted($name)) {
                continue;
            }
            if (!$this->affordable((int) $stat['size'], (int) $stat['comp_size'])) {
                continue;
            }
            // The declared size is attacker-controlled, so the read itself is capped too.
            $data = $zip->getFromIndex($i, self::MAX_ENTRY_BYTES);
            if ($data === false) {
                $this->skip('encrypted or damaged');
                continue;
            }
            $this->budget -= strlen($data);
            $visit($name, $data);
        }
        $zip->close();
    }

    private function affordable(int $size, int $compressed): bool
    {
        if ($size > self::MAX_ENTRY_BYTES) {
            $this->skip('oversized');
        } elseif ($size > $this->budget) {
            $this->skip('size limit reached');
        } elseif ($size > self::RATIO_FLOOR && $size / max(1, $compressed) > self::MAX_RATIO) {
            $this->skip('suspicious compression');
        } else {
            return true;
        }
        return false;
    }

    /** Handles .tar, .tar.gz, and a single gzipped file. gzopen() also reads plain files. */
    private function stream(string $abs, callable $visit): void
    {
        if (!function_exists('gzopen')) {
            $this->skip('no zlib extension');
            return;
        }
        $in = @gzopen($abs, 'rb');
        if ($in === false) {
            $this->skip('unreadable');
            return;
        }
        $header = self::take($in, self::BLOCK);
        if (substr($header, 257, 5) !== 'ustar') {
            $name = (string) preg_replace('/\.gz$/i', '', basename($abs));
            if (self::wanted($name)) {
                $data = $header . self::take($in, self::MAX_ENTRY_BYTES);
                if (strlen($data) > self::MAX_ENTRY_BYTES) {
                    $this->skip('oversized');
                }
                $visit($name, substr($data, 0, self::MAX_ENTRY_BYTES));
            }
            gzclose($in);
            return;
        }
        $longName = null;
        for ($count = 0; strlen($header) === self::BLOCK && trim($header, "\0") !== ''; $count++) {
            $size = (int) octdec((string) preg_replace('/[^0-7]/', '', substr($header, 124, 12)));
            $padded = (int) (ceil($size / self::BLOCK) * self::BLOCK);
            if ($count >= self::MAX_ENTRIES || $padded > $this->budget) {
                $this->skip($count >= self::MAX_ENTRIES ? 'too many entries' : 'size limit reached');
                break;
            }
            $this->budget -= $padded;
            $type = $header[156];
            $prefix = rtrim(substr($header, 345, 155), "\0");
            $name = $longName ?? (($prefix === '' ? '' : $prefix . '/') . rtrim(substr($header, 0, 100), "\0"));
            $longName = null;
            if ($type === 'L' && $size < 65536) {
                $longName = rtrim(self::take($in, $padded), "\0");
            } elseif (($type === '0' || $type === "\0") && $size > 0 && self::wanted($name) && $size <= self::MAX_ENTRY_BYTES) {
                $data = self::take($in, $padded);
                if (strlen($data) < $size) {
                    $this->skip('encrypted or damaged');
                    break;
                }
                $visit($name, substr($data, 0, $size));
            } else {
                if ($type === '0' && preg_match(self::TYPES, $name)) {
                    $this->skip('nested archive');
                } elseif ($size > self::MAX_ENTRY_BYTES && self::wanted($name)) {
                    $this->skip('oversized');
                }
                for ($left = $padded; $left > 0 && !gzeof($in); $left -= $step) {
                    $step = min($left, 1048576);
                    self::take($in, $step);
                }
            }
            $header = self::take($in, self::BLOCK);
        }
        gzclose($in);
    }

    /** @param resource $in */
    private static function take($in, int $bytes): string
    {
        $out = '';
        while (strlen($out) < $bytes && !gzeof($in)) {
            $chunk = @gzread($in, min(1048576, $bytes - strlen($out)));
            if ($chunk === false || $chunk === '') {
                break;
            }
            $out .= $chunk;
        }
        return $out;
    }
}
