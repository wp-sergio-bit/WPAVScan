<?php

namespace WPTriage;

/**
 * Looks for high-signal malicious JavaScript in unverified files and stored content.
 * The code is matched as text and is never executed. Rules need a combination of signals,
 * because individual calls such as atob() or fetch() are common in legitimate bundles.
 */
final class JsAnalyzer
{
    const MINER = '/\bcoinhive\b|coin-hive\.|\bcoinimp\b|\bcryptonight\b|webminepool|crypto-loot|\bdeepminer\b|stratum\+tcp:\/\//i';
    const DECODE = '(?:window\.)?(?:atob|unescape|decodeURIComponent|String\.fromCharCode)\s*\(';
    /** decodeURIComponent is left out because apps routinely use it on their own redirect URLs. */
    const REDIRECT_DECODE = '(?:window\.)?(?:atob|unescape|String\.fromCharCode)\s*\(';
    const CARD_FIELD = '/\b(?:cardnumber|card[-_]number|cc[-_]?num(?:ber)?|cvv2?|cvc)\b/i';
    const EXFIL = '/new\s+Image\s*\(|sendBeacon\s*\(|\bfetch\s*\(|XMLHttpRequest|new\s+WebSocket\s*\(/';
    const SKIM_WINDOW = 1200;
    const MAX_FIELD_MATCHES = 25;
    const MIN_OBFUSCATED_NAMES = 20;
    /** A function that builds a word list, then replaces itself with one that returns the list. */
    const WORD_LIST = '/\b([\w$]+)\s*=\s*function\s*\(\s*\)\s*\{\s*return\s+[\w$]+\s*;?\s*\}\s*[;,]?\s*(?:return\s+)?\1\s*\(\s*\)/';
    /** The list is rotated until a checksum of its entries matches. */
    const ROTATION = '/(?:\.push|\[\s*[\'"]push[\'"]\s*\])\s*\(\s*[\w$]+\s*(?:\.shift|\[\s*[\'"]shift[\'"]\s*\])\s*\(\s*\)\s*\)/';
    const MIN_CHECKSUM_PARTS = 4;
    /** An "already loaded?" test such as if(ndsw===undefined){ or if(typeof ndsw==="undefined"){ */
    const LOAD_GUARD = '/;\s*if\s*\(\s*(?:typeof\s+[\w$]+\s*={2,3}\s*[\'"]undefined[\'"]|[\w$]+\s*={2,3}\s*(?:undefined|void 0))\s*\)\s*\{/';
    const MIN_HOST_FILE = 200;
    const MAX_APPENDED = 40000;
    const PAYMENT_HOSTS = ['stripe.com', 'stripe.network', 'paypal.com', 'paypalobjects.com', 'braintreegateway.com', 'braintree-api.com', 'squareup.com', 'squarecdn.com', 'authorize.net', 'adyen.com', 'klarna.com', 'mollie.com', 'razorpay.com', 'checkout.com', 'worldpay.com', 'google.com', 'gstatic.com', 'w3.org', 'wordpress.org', 'woocommerce.com', 'github.com'];

    /** @return array<int,array{rule:string,severity:string,component_severity:string,line:int,title:string,why:string,evidence:string}> */
    public function analyze(string $js): array
    {
        $hits = [];
        $this->match($hits, $js, self::MINER, 'JS-MINER', 'critical', 'high', 'Cryptocurrency miner reference', 'Miners use visitors\' devices or the server to mine for the attacker.');
        $this->match($hits, $js, '/\b(?:eval|Function)\s*\(\s*' . self::DECODE . '/', 'JS-DECODED-EXEC', 'high', 'medium', 'JavaScript runs decoded code', 'Injected scripts hide their real behavior this way.');
        $this->match($hits, $js, '/document\.write\s*\(\s*' . self::DECODE . '/', 'JS-DECODED-EXEC', 'high', 'medium', 'JavaScript writes decoded markup', 'Injected scripts hide their real behavior this way.');
        $this->match($hits, $js, '/\.src\s*=\s*' . self::DECODE . '/', 'JS-HIDDEN-LOADER', 'high', 'medium', 'Script or image URL is hidden with encoding', 'Loaders hide the address of the attacker\'s server.');
        $this->match($hits, $js, '/\blocation(?:\.href)?\s*=\s*' . self::REDIRECT_DECODE . '|\blocation\.(?:replace|assign)\s*\(\s*' . self::REDIRECT_DECODE . '/', 'JS-HIDDEN-REDIRECT', 'high', 'medium', 'Redirect target is hidden with encoding', 'Malicious redirects send visitors to spam or scam pages.');
        $this->match($hits, $js, '/\b(?:eval|Function)\s*\(\s*(?:(?:decodeURIComponent|unescape|atob)\s*\(\s*)?(?:document\.cookie|(?:window\.)?name\s*\))/', 'JS-DECODED-EXEC', 'high', 'high', 'JavaScript runs code taken from a cookie or window name', 'The real payload is delivered separately, so this file looks harmless.');
        $this->wordList($hits, $js);
        $this->skimmer($hits, $js);
        if (preg_match_all('/\b_0x[a-f0-9]{4,}\b/', $js) >= self::MIN_OBFUSCATED_NAMES
            && preg_match('/createElement\s*\(|\beval\b|\blocation\b|\batob\b/', $js, $m, PREG_OFFSET_CAPTURE)) {
            $hits[] = $this->hit($js, $m[0][1], 'OBFUSCATED-JS', 'medium', 'low', 'Heavily obfuscated JavaScript', 'Some commercial code is obfuscated, but injected malware usually is too.');
        }
        if (preg_match('/(?:var|let|const)\s+([\w$]+)\s*=\s*' . self::REDIRECT_DECODE . '.{0,2000}?\blocation(?:\.href)?\s*=\s*\1\b/s', $js, $m, PREG_OFFSET_CAPTURE)
            || preg_match('/(?:var|let|const)\s+([\w$]+)\s*=\s*' . self::REDIRECT_DECODE . '.{0,2000}?\blocation\.(?:replace|assign)\s*\(\s*\1\b/s', $js, $m, PREG_OFFSET_CAPTURE)) {
            $hits[] = $this->hit($js, $m[0][1], 'JS-HIDDEN-REDIRECT', 'high', 'medium', 'Redirect target is hidden with encoding', 'Malicious redirects send visitors to spam or scam pages.');
        }
        if (preg_match('/String\.fromCharCode\s*\(\s*(?:\d{2,3}\s*,\s*){11,}\d{2,3}\s*\)/', $js, $m, PREG_OFFSET_CAPTURE)) {
            $hits[] = $this->hit($js, $m[0][1], 'OBFUSCATED-JS-CHARCODES', 'high', 'medium', 'JavaScript text is spelled out with character codes', 'Injected scripts hide URLs and code this way.');
        }
        return $hits;
    }

    /** Miners and obfuscated scripts can also be embedded in PHP templates. */
    public function embedded(string $text): array
    {
        $hits = [];
        $this->match($hits, $text, self::MINER, 'JS-MINER', 'critical', 'high', 'Cryptocurrency miner reference', 'Miners use visitors\' devices or the server to mine for the attacker.');
        if (preg_match_all('/\b_0x[a-f0-9]{4,}\b/', $text, $m, PREG_OFFSET_CAPTURE) >= self::MIN_OBFUSCATED_NAMES) {
            $hits[] = $this->hit($text, $m[0][0][1], 'OBFUSCATED-JS', 'high', 'medium', 'Obfuscated JavaScript inside a PHP file', 'Injected scripts are commonly hidden in theme templates this way.');
        }
        $offset = self::wordListOffset($text);
        if ($offset !== null) {
            $hits[] = $this->hit($text, $offset, 'JS-STRING-ARRAY', 'high', 'medium', 'JavaScript in a PHP file hides its text in a shuffled word list', 'Injected scripts are commonly hidden in theme templates this way.');
        }
        return $hits;
    }

    /** Start of a shuffled word list, which common obfuscators generate, or null. */
    private static function wordListOffset(string $js): ?int
    {
        if (!preg_match(self::WORD_LIST, $js, $list, PREG_OFFSET_CAPTURE)
            || !preg_match_all(self::ROTATION, $js, $rotations, PREG_OFFSET_CAPTURE)) {
            return null;
        }
        foreach ($rotations[0] as [, $at]) {
            $start = max(0, $at - 2500);
            if (substr_count(substr($js, $start, $at - $start), 'parseInt(') >= self::MIN_CHECKSUM_PARTS) {
                return min($list[0][1], $at);
            }
        }
        return null;
    }

    /**
     * Obfuscation alone may be a commercial script. Obfuscation added after the end of a normal
     * script is how mass infections modify every .js file on a site.
     */
    private function wordList(array &$hits, string $js): void
    {
        $offset = self::wordListOffset($js);
        if ($offset === null) {
            return;
        }
        $hits[] = $this->hit($js, $offset, 'JS-STRING-ARRAY', 'high', 'medium', 'JavaScript hides its text in a shuffled word list', 'Some commercial code is protected this way, but injected malware usually is too.');

        $from = max(0, $offset - 6000);
        $start = null;
        if (preg_match_all(self::LOAD_GUARD, substr($js, $from, $offset - $from), $guards, PREG_OFFSET_CAPTURE)) {
            $start = $from + end($guards[0])[1];
        } elseif (preg_match_all('/(?:\}\s*\)?\s*\([^(){}]{0,60}\)\s*\)?|\}\s*\)|sourceMappingURL=\S+)\s*;*\s*(?=(?:var|const|let|function|\(function)\b|\(function)/', substr($js, $from, $offset - $from), $ends, PREG_OFFSET_CAPTURE)) {
            $start = $from + $ends[0][0][1] + strlen($ends[0][0][0]);
        }
        if ($start === null || $start < self::MIN_HOST_FILE || strlen($js) - $start > self::MAX_APPENDED) {
            return;
        }
        // The script before it must be a different kind of code, not the start of the same obfuscated bundle.
        $before = substr($js, 0, $start);
        if (preg_match('/\b_0x[a-f0-9]{4,}\b|\b0x[a-f0-9]+\)\s*[+\]]/', $before)) {
            return;
        }
        $hits[] = $this->hit($js, $start, 'JS-APPENDED-CODE', 'critical', 'high', 'Obfuscated code was added to the end of a normal script', 'Mass infections add the same block to every .js file. Restore the file from a clean copy.');
    }

    private function match(array &$hits, string $js, string $pattern, string $rule, string $severity, string $component, string $title, string $why): void
    {
        if (preg_match($pattern, $js, $m, PREG_OFFSET_CAPTURE)) {
            $hits[] = $this->hit($js, $m[0][1], $rule, $severity, $component, $title, $why);
        }
    }

    /** A skimmer reads a card field and sends data to a host that is not a known payment provider. */
    private function skimmer(array &$hits, string $js): void
    {
        if (!preg_match_all(self::CARD_FIELD, $js, $fields, PREG_OFFSET_CAPTURE)) {
            return;
        }
        foreach (array_slice($fields[0], 0, self::MAX_FIELD_MATCHES) as [, $offset]) {
            $start = max(0, $offset - self::SKIM_WINDOW);
            $near = substr($js, $start, self::SKIM_WINDOW * 2);
            if (!preg_match(self::EXFIL, $near) || !preg_match_all('#https?://([a-z0-9.-]+)#i', $near, $urls)) {
                continue;
            }
            foreach ($urls[1] as $host) {
                if (!self::isPaymentHost(strtolower($host))) {
                    $hits[] = $this->hit($js, $offset, 'JS-CARD-SKIMMER', 'critical', 'medium', 'Card fields are read near a request to ' . $host,
                        'Skimmers copy checkout data to an attacker\'s server. Confirm this host is your payment provider.');
                    return;
                }
            }
        }
    }

    private static function isPaymentHost(string $host): bool
    {
        foreach (self::PAYMENT_HOSTS as $known) {
            if ($host === $known || substr($host, -strlen('.' . $known)) === '.' . $known) {
                return true;
            }
        }
        return false;
    }

    private function hit(string $js, int $offset, string $rule, string $severity, string $component, string $title, string $why): array
    {
        return [
            'rule' => $rule,
            'severity' => $severity,
            'component_severity' => $component,
            'line' => substr_count($js, "\n", 0, $offset) + 1,
            'title' => $title,
            'why' => $why,
            'evidence' => substr($js, max(0, $offset - 30), 140),
        ];
    }
}
