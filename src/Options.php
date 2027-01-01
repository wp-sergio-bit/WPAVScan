<?php

namespace WPAVScan;

/** Scan settings chosen on the command line. The defaults match a plain "wpavscan scan". */
final class Options
{
    const NORMAL = 1;
    const STRICT = 2;
    const PARANOID = 3;

    /** @var int 1 normal, 2 no discount for unverified plugins and themes, 3 also weak signals, archives, and oversized files */
    public $level = self::NORMAL;
    /** @var bool look for vulnerable code in plugins and themes */
    public $audit = false;
    /** @var YaraScanner|null */
    public $yara = null;

    public function strict(): bool
    {
        return $this->level >= self::STRICT;
    }

    public function paranoid(): bool
    {
        return $this->level >= self::PARANOID;
    }
}
