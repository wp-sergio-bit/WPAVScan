<?php

namespace WPTriage;

/** Finds PHP inside files that should not contain any, such as images, styles, and archives. */
final class HiddenPhp
{
    const FULL_TAG = '<?php';
    /**
     * <?= and <? occur by chance in binary files, and <?xml and <?xpacket are ordinary markup.
     * Only a tag followed by readable text counts.
     */
    const SHORT_TAG = '/<\?(?:=|(?!php\b|=|xml\b|xpacket\s+(?:begin|end)=))[\x09\x0A\x0D\x20-\x7E]{8}/i';
    const ARCHIVE_NAME = '/\.(?:zip|tar|t?gz|bz2|7z|rar)$/i';

    /**
     * Returns code to analyze, with the line numbers of the file, or null when there is no PHP.
     * "full" tells whether a <?php tag was found. Short tags alone prove nothing, so callers must
     * report them only when the code itself is dangerous.
     *
     * @return array{code:string,full:bool,binary:bool}|null
     */
    public static function find(string $data): ?array
    {
        if (stripos($data, self::FULL_TAG) !== false) {
            return ['code' => $data, 'full' => true, 'binary' => false];
        }
        if (strpos($data, '<?') === false || !preg_match(self::SHORT_TAG, $data, $m, PREG_OFFSET_CAPTURE)) {
            return null;
        }
        $at = $m[0][1];
        // Chance matches later in a binary file would only slow the parser down.
        $code = (string) preg_replace('/<\?(?![\x09\x0A\x0D\x20-\x7E]{2})/', '< ', substr($data, $at));
        return ['code' => str_repeat("\n", substr_count($data, "\n", 0, $at)) . $code, 'full' => false, 'binary' => (bool) preg_match('/[\x00-\x08\x0E-\x1F]/', $data)];
    }

    /** The most severe high or critical hit in code that uses short tags only, or null. */
    public static function dangerousShortTag(string $data, string $path): ?array
    {
        $found = self::find($data);
        if ($found === null || $found['full']) {
            return null;
        }
        $worst = null;
        foreach (self::serious(self::analyze(new BehaviorAnalyzer(), $found, $path)) as $hit) {
            if ($worst === null || Finding::SEVERITIES[$hit['severity']] > Finding::SEVERITIES[$worst['severity']]) {
                $worst = $hit;
            }
        }
        return $worst;
    }

    /** Random bytes after a short tag can look like scrambled names, so binary files need real behavior. */
    public static function analyze(BehaviorAnalyzer $analyzer, array $found, string $path): array
    {
        $hits = $analyzer->analyze($found['code'], $path);
        return !$found['binary'] ? $hits : array_values(array_filter($hits, function (array $hit) {
            return strpos($hit['rule'], 'OBFUSCATED-') !== 0;
        }));
    }

    public static function serious(array $hits): array
    {
        return array_values(array_filter($hits, function (array $hit) {
            return Finding::SEVERITIES[$hit['severity']] >= Finding::SEVERITIES['high'];
        }));
    }

    /** A real archive may hold plain PHP files. That is normal, and level 3 looks inside. */
    public static function isArchive(string $head): bool
    {
        return (bool) preg_match('/^(?:PK(?:\x03\x04|\x05\x06|\x07\x08)|\x1F\x8B|BZh|7z\xBC\xAF|Rar!)/', $head) || substr($head, 257, 5) === 'ustar';
    }

    /** SQL dumps contain whole posts and snippets, so PHP counts only when the file starts with it. */
    public static function isDump(string $path, string $head): bool
    {
        return preg_match('/\.sql$/i', $path) && strncmp(ltrim($head), '<?', 2) !== 0;
    }
}
