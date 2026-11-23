<?php

namespace WPTriage;

final class MysqlDatabase extends Database
{
    const CR_CONNECTION_ERROR = 2002;
    const CR_CONN_HOST_ERROR = 2003;

    const SOCKETS = [
        '/var/run/mysqld/mysqld.sock',
        '/run/mysqld/mysqld.sock',
        '/var/lib/mysql/mysql.sock',
        '/tmp/mysql.sock',
        '/Applications/MAMP/tmp/mysql/mysql.sock',
        '/Applications/XAMPP/xamppfiles/var/mysql/mysql.sock',
        '/opt/lampp/var/mysql/mysql.sock',
    ];

    private $db;

    public function __construct(array $config)
    {
        if (!class_exists('mysqli')) {
            throw new \RuntimeException('The PHP mysqli extension is not available.');
        }
        $target = self::parseHost((string) ($config['DB_HOST'] ?? 'localhost'));
        mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);
        $db = self::connect($target, $config);
        $db->set_charset('utf8mb4');
        $db->query('SET SESSION TRANSACTION READ ONLY');
        $db->query('START TRANSACTION READ ONLY');
        $this->db = $db;
    }

    /** Tries each route in order. Only "server unreachable" moves on, so a rejected login is reported as is. */
    private static function connect(array $target, array $config): \mysqli
    {
        $routes = self::routes($target, array_values(array_filter(self::socketCandidates(), function ($path) {
            return @filetype($path) === 'socket';
        })));
        $tried = [];
        foreach ($routes as $route) {
            $db = mysqli_init();
            // wp-config.php is untrusted: a rogue server could otherwise request local files.
            $db->options(MYSQLI_OPT_LOCAL_INFILE, 0);
            $db->options(MYSQLI_OPT_CONNECT_TIMEOUT, 5);
            try {
                $db->real_connect($route['host'], (string) ($config['DB_USER'] ?? ''), (string) ($config['DB_PASSWORD'] ?? ''), (string) ($config['DB_NAME'] ?? ''), $route['port'], $route['socket']);
                return $db;
            } catch (\mysqli_sql_exception $e) {
                if ($e->getCode() !== self::CR_CONNECTION_ERROR && $e->getCode() !== self::CR_CONN_HOST_ERROR) {
                    throw $e;
                }
                $tried[] = $route['socket'] ?? ($route['host'] . ($route['port'] !== null ? ':' . $route['port'] : ''));
            }
        }
        throw new \RuntimeException('Could not reach the MySQL server. Tried: ' . implode(', ', $tried));
    }

    /**
     * For a plain "localhost", adds existing well-known sockets and then TCP,
     * because the CLI PHP often has a different default socket than the web server.
     *
     * @param string[] $sockets
     * @return array<int,array{host:?string,port:?int,socket:?string}>
     */
    public static function routes(array $target, array $sockets): array
    {
        if ($target['socket'] !== null || strtolower((string) $target['host']) !== 'localhost') {
            return [$target];
        }
        $routes = [$target];
        foreach (array_unique($sockets) as $socket) {
            $routes[] = ['host' => 'localhost', 'port' => $target['port'], 'socket' => $socket];
        }
        $routes[] = ['host' => '127.0.0.1', 'port' => $target['port'] ?? 3306, 'socket' => null];
        return $routes;
    }

    /** @return string[] */
    private static function socketCandidates(): array
    {
        return array_merge(array_filter([(string) ini_get('mysqli.default_socket')]), self::SOCKETS);
    }

    /** @return array{host:?string,port:?int,socket:?string} */
    public static function parseHost(string $host): array
    {
        if (preg_match('/^\[([0-9a-fA-F:.]+)\](?::(\d+))?$/', $host, $m)) {
            return ['host' => $m[1], 'port' => isset($m[2]) ? (int) $m[2] : null, 'socket' => null];
        }
        if (substr_count($host, ':') > 1) {
            return ['host' => $host, 'port' => null, 'socket' => null];
        }
        $parts = explode(':', $host, 2);
        $name = $parts[0] === '' ? 'localhost' : $parts[0];
        $rest = $parts[1] ?? null;
        if ($rest !== null && ctype_digit($rest)) {
            return ['host' => $name, 'port' => (int) $rest, 'socket' => null];
        }
        if ($rest !== null && $rest !== '') {
            return ['host' => $name, 'port' => null, 'socket' => $rest];
        }
        return ['host' => $name, 'port' => null, 'socket' => null];
    }

    public static function isLocal(string $host): bool
    {
        $target = self::parseHost($host);
        return $target['socket'] !== null || in_array(strtolower((string) $target['host']), ['localhost', '127.0.0.1', '::1'], true);
    }

    protected function run(string $sql, array $params): array
    {
        $stmt = $this->db->prepare($sql);
        if ($params !== []) {
            $stmt->bind_param(str_repeat('s', count($params)), ...array_map('strval', $params));
        }
        $stmt->execute();
        $result = $stmt->get_result();
        $rows = $result === false ? [] : $result->fetch_all(MYSQLI_ASSOC);
        $stmt->close();
        return $rows;
    }

    public function tableExists(string $table): bool
    {
        $rows = $this->select('SELECT 1 AS found FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name = ? LIMIT 1', [$table]);
        return $rows !== [];
    }
}
