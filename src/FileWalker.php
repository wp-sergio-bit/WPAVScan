<?php

namespace WPTriage;

/** Walks a tree without following symlinks, so a link cannot pull the scan outside the site. */
final class FileWalker
{
    /** @return array<string,array{abs:string,size:int,link:bool,mtime:int,ctime:int}> keyed by site-relative path */
    public function walk(string $root, Report $report, ?Progress $progress = null): array
    {
        $progress = $progress ?? Progress::off();
        $files = [];
        $stack = [''];
        while ($stack !== []) {
            $rel = array_pop($stack);
            $dir = $rel === '' ? $root : $root . '/' . $rel;
            $names = @scandir($dir);
            if ($names === false) {
                $report->stats['unreadable']++;
                $report->gap('Some directories could not be read. Run as the site owner or root.');
                continue;
            }
            foreach ($names as $name) {
                if ($name === '.' || $name === '..') {
                    continue;
                }
                $childRel = $rel === '' ? $name : $rel . '/' . $name;
                $abs = $root . '/' . $childRel;
                $progress->update(count($files), null, $childRel);
                if (is_link($abs)) {
                    $files[$childRel] = ['abs' => $abs, 'size' => 0, 'link' => true, 'mtime' => 0, 'ctime' => 0];
                } elseif (is_dir($abs)) {
                    $stack[] = $childRel;
                } elseif (is_file($abs)) {
                    // PHP writes these logs in almost any directory. The match is exact, so error_log.php is still scanned.
                    if ($name === 'error_log') {
                        continue;
                    }
                    $files[$childRel] = ['abs' => $abs, 'size' => (int) @filesize($abs), 'link' => false, 'mtime' => (int) @filemtime($abs), 'ctime' => (int) @filectime($abs)];
                    if (!is_readable($abs)) {
                        $report->stats['unreadable']++;
                        $report->gap('Some files could not be read. Run as the site owner or root.');
                    }
                }
            }
        }
        ksort($files, SORT_STRING);
        $report->stats['files'] = count($files);
        return $files;
    }
}
