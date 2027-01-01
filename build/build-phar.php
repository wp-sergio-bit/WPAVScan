<?php
// Usage: php -d phar.readonly=0 build/build-phar.php

if (ini_get('phar.readonly')) {
    fwrite(STDERR, "Run with: php -d phar.readonly=0 build/build-phar.php\n");
    exit(1);
}

$root = dirname(__DIR__);
$dist = $root . '/dist';
if (!is_dir($dist)) {
    mkdir($dist, 0755, true);
}
$target = $dist . '/wpavscan.phar';
@unlink($target);

$phar = new Phar($target, 0, 'wpavscan.phar');
$phar->startBuffering();
foreach (glob($root . '/src/*.php') as $file) {
    $phar->addFile($file, 'src/' . basename($file));
}
$phar->addFile($root . '/rules/indicators.json', 'rules/indicators.json');
$phar->addFile($root . '/rules/yara/webshells-php.yar', 'rules/yara/webshells-php.yar');
$phar->addFile($root . '/LICENSE', 'LICENSE');
$entry = preg_replace('/^#!.*\n/', '', (string) file_get_contents($root . '/bin/wpavscan'));
$phar->addFromString('bin/wpavscan', $entry);
$phar->setStub("#!/usr/bin/env php\n<?php Phar::mapPhar('wpavscan.phar'); require 'phar://wpavscan.phar/bin/wpavscan'; __HALT_COMPILER();\n");
$phar->setSignatureAlgorithm(Phar::SHA256);
$phar->stopBuffering();
chmod($target, 0755);

echo $target . ' sha256=' . hash_file('sha256', $target) . "\n";
