<?php

namespace WPTriage;

/**
 * Flags code written to hide what it does, whatever that turns out to be.
 * Works on tokens from BehaviorAnalyzer. Scanned code is never executed.
 * BehaviorAnalyzer resolves hidden function names, and this class only looks at how the code is written.
 */
final class ObfuscationAnalyzer
{
    const DECODERS = ['base64_decode' => 1, 'gzinflate' => 1, 'gzuncompress' => 1, 'gzdecode' => 1, 'str_rot13' => 1, 'strrev' => 1, 'hex2bin' => 1, 'convert_uudecode' => 1, 'rawurldecode' => 1, 'urldecode' => 1];
    const HIDDEN_NAMES = ['str_replace', 'function_exists', 'base64_decode', 'gzinflate', 'str_rot13', 'strrev', 'eval', 'assert', 'system', 'exec', 'shell_exec', 'passthru', 'file_get_contents', 'file_put_contents', 'curl_exec', 'create_function', 'call_user_func', 'call_user_func_array', 'get_option', 'update_option', 'wp_enqueue_script', 'wp_insert_user'];
    /** Base64 prefixes of images, fonts, and SVG, which plugins legitimately embed. */
    const MEDIA_BLOB = '/^.(?:data:|iVBOR|R0lGOD|\/9j\/|PHN2Z|PD94b|d09G|AAEAAA|UklGR|Qk[0-9A-Z])/';
    const MIN_OFFSET_CHAIN = 4;
    const MIN_CHR_CHAIN = 4;
    const MIN_ESCAPES_IN_LITERAL = 2;
    const MIN_ESCAPED_TOTAL = 6;
    const MIN_LOOKALIKE_NAMES = 3;
    const MIN_INDEXED_CALLS = 2;
    const MIN_GOTOS = 5;
    const MIN_PACKED_LITERAL = 200;
    const MIN_BLOB = 2048;
    const MIN_BARE_BLOB = 4096;
    const MIN_SPLIT_CHAINS = 5;
    const MIN_SPLIT_FRAGMENTS = 3;
    const MIN_SCATTERED_INDEXES = 6;
    const MIN_SCATTERED_MAX = 16;

    private $t = [];
    private $n = 0;
    private $lines = [];
    private $hits = [];

    /** @return array<int,array<string,mixed>> */
    public function analyze(array $tokens, array $lines): array
    {
        $this->t = $tokens;
        $this->n = count($tokens);
        $this->lines = $lines;
        $this->hits = [];
        $this->stringOffsets();
        $this->scatteredOffsets();
        $this->charChains();
        $this->splitStrings();
        $this->separatedNames();
        $this->escapedStrings();
        $this->lookalikeNames();
        $this->indexedCalls();
        $this->packedData();
        $this->gotos();
        return $this->hits;
    }

    /** Names assembled one character at a time, as in $a[33].$a[30].$a[29]. */
    private function stringOffsets(): void
    {
        for ($i = 0; $i < $this->n; $i++) {
            if ($this->t[$i][0] !== T_VARIABLE) {
                continue;
            }
            $read = $this->offsetRead($i);
            if ($read === null) {
                continue;
            }
            $name = $this->t[$i][1];
            $values = [$read[1]];
            $k = $read[0];
            while ($this->text($k + 1) === '.' && ($this->t[$k + 2][1] ?? null) === $name) {
                $next = $this->offsetRead($k + 2);
                if ($next === null) {
                    break;
                }
                $values[] = $next[1];
                $k = $next[0];
            }
            if (count($values) >= self::MIN_OFFSET_CHAIN && !self::isOrdered($values)) {
                $this->hit('OBFUSCATED-STRING-OFFSETS', $this->t[$i][2], 'Text is assembled from single characters of a string', 'This hides function names and URLs from scanners and readers.');
                return;
            }
            $i = $k;
        }
    }

    /** Many scattered reads from one long string, mixed with text: $v[0] . 'cou' . $v[21]. */
    private function scatteredOffsets(): void
    {
        $indexes = [];
        $first = [];
        for ($i = 0; $i < $this->n; $i++) {
            if ($this->t[$i][0] !== T_VARIABLE) {
                continue;
            }
            $read = $this->offsetRead($i);
            if ($read === null || $read[1] === null || ($this->text($i - 1) !== '.' && $this->text($read[0] + 1) !== '.')) {
                continue;
            }
            $name = $this->t[$i][1];
            $indexes[$name][$read[1]] = true;
            $first[$name] = $first[$name] ?? $this->t[$i][2];
        }
        foreach ($indexes as $name => $values) {
            if (count($values) >= self::MIN_SCATTERED_INDEXES && max(array_keys($values)) >= self::MIN_SCATTERED_MAX) {
                $this->hit('OBFUSCATED-STRING-OFFSETS', $first[$name], 'Text is assembled from single characters of a string', 'This hides function names and URLs from scanners and readers.');
                return;
            }
        }
    }

    /** Encoded data broken into pieces so that signatures cannot match it: 'ZX' . 'Jyb3' . 'Jfc'. */
    private function splitStrings(): void
    {
        $chains = 0;
        $first = null;
        for ($i = 0; $i < $this->n; $i++) {
            if (!$this->isFragment($i)) {
                continue;
            }
            $count = 1;
            $k = $i;
            while ($this->text($k + 1) === '.' && $this->isFragment($k + 2)) {
                $count++;
                $k += 2;
            }
            if ($count >= self::MIN_SPLIT_FRAGMENTS) {
                $chains++;
                $first = $first ?? $this->t[$i][2];
                if ($this->text($i - 1) === '(' && $this->decoderAt($i - 2) !== null) {
                    $chains = self::MIN_SPLIT_CHAINS;
                }
            }
            $i = $k;
        }
        if ($chains >= self::MIN_SPLIT_CHAINS) {
            $this->hit('OBFUSCATED-SPLIT-STRINGS', (int) $first, 'Encoded strings are split into fragments', 'Splitting data defeats signature scanners.');
        }
    }

    private function isFragment(int $i): bool
    {
        return ($this->t[$i][0] ?? 0) === T_CONSTANT_ENCAPSED_STRING && (bool) preg_match('/^.[A-Za-z0-9+\/=]{1,40}.$/', $this->t[$i][1]);
    }

    /** Function names padded with separators, as in 'fu..n..c..t..i..o..n'. */
    private function separatedNames(): void
    {
        foreach ($this->t as [$id, $text, $line]) {
            if ($id !== T_CONSTANT_ENCAPSED_STRING || strlen($text) < 8 || strlen($text) > 80) {
                continue;
            }
            $inner = substr($text, 1, -1);
            $plain = strtolower((string) preg_replace('/[^A-Za-z0-9_]/', '', $inner));
            $separators = strlen($inner) - strlen($plain);
            if ($separators >= 3 && $separators * 2 >= strlen($plain) && in_array($plain, self::HIDDEN_NAMES, true)) {
                $this->hit('OBFUSCATED-SPLIT-NAME', $line, 'A function name is padded with separators', 'This hides which function the code really calls.');
                return;
            }
        }
    }

    /** @return array{0:int,1:?int}|null closing token and the index when it is a plain number */
    private function offsetRead(int $i): ?array
    {
        $open = $this->text($i + 1);
        if ($open !== '[' && $open !== '{') {
            return null;
        }
        $close = $open === '[' ? ']' : '}';
        $numbers = 0;
        for ($k = $i + 2; $k < $this->n && $k < $i + 16; $k++) {
            [$id, $text] = $this->t[$k];
            if ($id === 0 && $text === $close) {
                if ($numbers === 0) {
                    return null;
                }
                return [$k, $k === $i + 3 ? intval($this->t[$i + 2][1], 0) : null];
            }
            if ($id === T_LNUMBER) {
                $numbers++;
            } elseif ($id !== 0 || !in_array($text, ['(', ')', '+', '-', '*', '/', '%'], true)) {
                return null;
            }
        }
        return null;
    }

    /** Reading parts in order, as in hex color expansion, or in reverse for byte swapping, is ordinary code. */
    private static function isOrdered(array $values): bool
    {
        if (in_array(null, $values, true)) {
            return false;
        }
        $up = true;
        $down = true;
        for ($i = 1, $c = count($values); $i < $c; $i++) {
            $up = $up && $values[$i] >= $values[$i - 1];
            $down = $down && $values[$i] <= $values[$i - 1];
        }
        return $up || $down;
    }

    /** Readable text spelled out as chr(115).chr(121)... */
    private function charChains(): void
    {
        for ($i = 0; $i < $this->n; $i++) {
            $read = $this->chrRead($i);
            if ($read === null) {
                continue;
            }
            $count = $read[1] ? 1 : 0;
            $k = $read[0];
            while ($this->text($k + 1) === '.') {
                $next = $this->chrRead($k + 2);
                if ($next === null) {
                    break;
                }
                $count += $next[1] ? 1 : 0;
                $k = $next[0];
            }
            if ($count >= self::MIN_CHR_CHAIN) {
                $this->hit('OBFUSCATED-CHAR-CODES', $this->t[$i][2], 'Text is spelled out with character codes', 'This hides function names and URLs from scanners and readers.');
                return;
            }
            $i = $k;
        }
    }

    /** @return array{0:int,1:bool}|null closing token, and whether the code is a readable character */
    private function chrRead(int $i): ?array
    {
        if (($this->t[$i][0] ?? 0) !== T_STRING || strtolower($this->t[$i][1]) !== 'chr' || $this->text($i + 1) !== '(') {
            return null;
        }
        if (($this->t[$i + 2][0] ?? 0) !== T_LNUMBER || $this->text($i + 3) !== ')') {
            return null;
        }
        $code = intval($this->t[$i + 2][1], 0);
        return [$i + 3, $code >= 48 && $code <= 122 && ctype_alnum(chr($code))];
    }

    /** Ordinary letters written as \x73 or \163. Binary data and regex ranges do not need this. */
    private function escapedStrings(): void
    {
        $total = 0;
        $first = null;
        foreach ($this->t as [$id, $text, $line]) {
            $double = $id === T_CONSTANT_ENCAPSED_STRING && $text[0] === '"';
            if ((!$double && $id !== T_ENCAPSED_AND_WHITESPACE) || strpos($text, '\\') === false || strpos($text, '-\\') !== false) {
                continue;
            }
            if (!preg_match_all('/\\\\(?:\\\\|x[0-9a-fA-F]{1,2}|[0-7]{1,3})/', $text, $m)) {
                continue;
            }
            $letters = 0;
            foreach ($m[0] as $escape) {
                if ($escape === '\\\\') {
                    continue;
                }
                $code = $escape[1] === 'x' ? hexdec(substr($escape, 2)) : octdec(substr($escape, 1));
                if ($code >= 48 && $code <= 122 && (ctype_alnum(chr((int) $code)) || $code === 95)) {
                    $letters++;
                }
            }
            // File signatures and crypto constants contain real binary bytes. Disguised text does not.
            if ($letters >= self::MIN_ESCAPES_IN_LITERAL && preg_match('/^[\x20-\x7E\r\n\t]*$/', stripcslashes($text))) {
                $total += $letters;
                $first = $first ?? $line;
            }
        }
        if ($total >= self::MIN_ESCAPED_TOTAL) {
            $this->hit('OBFUSCATED-ESCAPED-TEXT', (int) $first, 'Ordinary text is written as hex or octal escapes', 'Legitimate code has no reason to escape plain letters.');
        }
    }

    /** Machine-generated names such as $O00O0_O__O, which are meant to be unreadable. */
    private function lookalikeNames(): void
    {
        $seen = [];
        $first = null;
        foreach ($this->t as [$id, $text, $line]) {
            if ($id !== T_VARIABLE || isset($seen[$text])) {
                continue;
            }
            $name = substr($text, 1);
            $generated = (bool) preg_match('/^[\x80-\xFF]+$/', $name);
            if (!$generated && strlen($name) >= 8 && count(count_chars($name, 1)) <= 4) {
                $generated = preg_match('/[A-Z]/', $name) && !preg_match('/[a-z]/', $name) && preg_match('/[\d_]/', $name);
            }
            if ($generated) {
                $seen[$text] = true;
                $first = $first ?? $line;
            }
        }
        if (count($seen) >= self::MIN_LOOKALIKE_NAMES) {
            $this->hit('OBFUSCATED-NAMES', (int) $first, 'Variable names are machine-generated lookalikes', 'Obfuscators use names like O00O0_O to make code unreadable.');
        }
    }

    /** Functions called through a numbered array or $GLOBALS, so their names never appear at the call. */
    private function indexedCalls(): void
    {
        $count = 0;
        $first = null;
        for ($i = 0; $i < $this->n; $i++) {
            if ($this->t[$i][0] !== T_VARIABLE || $this->text($i + 1) !== '[') {
                continue;
            }
            $prev = $this->t[$i - 1][0] ?? 0;
            if ($prev === T_OBJECT_OPERATOR || $prev === T_DOUBLE_COLON) {
                continue;
            }
            $indexId = $this->t[$i + 2][0] ?? 0;
            $numbered = $indexId === T_LNUMBER;
            $global = $this->t[$i][1] === '$GLOBALS' && $indexId === T_CONSTANT_ENCAPSED_STRING;
            if (($numbered || $global) && $this->text($i + 3) === ']' && $this->text($i + 4) === '(') {
                $count++;
                $first = $first ?? $this->t[$i][2];
            }
        }
        if ($count >= self::MIN_INDEXED_CALLS) {
            $this->hit('OBFUSCATED-INDEXED-CALLS', (int) $first, 'Functions are called through array entries', 'This keeps the real function names out of the code.');
        }
    }

    /** Layered decoders on an embedded string, or a very large encoded string in a file that decodes. */
    private function packedData(): void
    {
        $hasDecoder = false;
        for ($i = 0; $i < $this->n; $i++) {
            $name = $this->decoderAt($i);
            if ($name === null) {
                continue;
            }
            $hasDecoder = true;
            $k = $i + 2;
            $layers = 1;
            while ($this->decoderAt($k) !== null) {
                $layers++;
                $k += 2;
            }
            if ($layers >= 2 && ($this->t[$k][0] ?? 0) === T_CONSTANT_ENCAPSED_STRING && strlen($this->t[$k][1]) >= self::MIN_PACKED_LITERAL) {
                $this->hit('OBFUSCATED-PACKED', $this->t[$i][2], 'An embedded string is unpacked through several decoders', 'Layered encoding is used to hide a payload.');
                break;
            }
        }
        foreach ($this->t as [$id, $text, $line]) {
            // Without a visible decoder call, only a long unbroken non-media blob counts.
            $size = $hasDecoder ? self::MIN_BLOB : self::MIN_BARE_BLOB;
            $shape = $hasDecoder ? '/^.[A-Za-z0-9+\/=%\s\\\\x]+.$/s' : '/^.[A-Za-z0-9+\/=%]+.$/';
            $percent = $id === T_CONSTANT_ENCAPSED_STRING && strlen($text) >= self::MIN_BARE_BLOB && substr_count($text, '%') * 6 >= strlen($text) && strpos($text, ' ') === false;
            if ($percent || ($id === T_CONSTANT_ENCAPSED_STRING && strlen($text) >= $size && preg_match($shape, $text) && !preg_match(self::MEDIA_BLOB, $text))) {
                $this->hit('OBFUSCATED-BLOB', $line, 'Large encoded string in a file that decodes data', 'Encoded blobs are commonly used to hide payloads.', 'low');
                return;
            }
        }
    }

    private function decoderAt(int $i): ?string
    {
        if (($this->t[$i][0] ?? 0) !== T_STRING || $this->text($i + 1) !== '(') {
            return null;
        }
        $name = strtolower($this->t[$i][1]);
        return isset(self::DECODERS[$name]) ? $name : null;
    }

    private function gotos(): void
    {
        $gotos = 0;
        $statements = 0;
        $first = null;
        foreach ($this->t as [$id, $text, $line]) {
            if ($id === T_GOTO) {
                $gotos++;
                $first = $first ?? $line;
            } elseif ($id === 0 && $text === ';') {
                $statements++;
            }
        }
        if ($gotos >= self::MIN_GOTOS && $gotos * 10 >= $statements) {
            $this->hit('OBFUSCATED-GOTO', (int) $first, 'Control flow is scrambled with goto', 'Obfuscators use dense goto jumps to hide what code does.');
        }
    }

    private function text(int $i): ?string
    {
        return $this->t[$i][1] ?? null;
    }

    private function hit(string $rule, int $line, string $title, string $why, string $component = 'medium'): void
    {
        $this->hits[] = [
            'rule' => $rule,
            'severity' => 'high',
            'component_severity' => $component,
            'category' => 'obfuscated',
            'line' => $line,
            'title' => $title,
            'why' => $why,
            'evidence' => (string) ($this->lines[$line - 1] ?? ''),
        ];
    }
}
