<?php

namespace WPTriage;

/** Reads a SQLite copy of the WordPress tables, opened read-only. */
final class SqliteDatabase extends Database
{
    private $pdo;

    public function __construct(string $path)
    {
        if (!is_file($path)) {
            throw new \RuntimeException("SQLite file not found: {$path}");
        }
        $this->pdo = new \PDO('sqlite:' . $path, null, null, [\PDO::ATTR_ERRMODE => \PDO::ERRMODE_EXCEPTION, \PDO::ATTR_DEFAULT_FETCH_MODE => \PDO::FETCH_ASSOC]);
        $this->pdo->exec('PRAGMA query_only = ON');
    }

    public function isSqlite(): bool
    {
        return true;
    }

    protected function run(string $sql, array $params): array
    {
        $stmt = $this->pdo->prepare($sql);
        $stmt->execute(array_values($params));
        return $stmt->fetchAll();
    }

    public function tableExists(string $table): bool
    {
        return $this->select("SELECT 1 AS found FROM sqlite_master WHERE type = 'table' AND name = ? LIMIT 1", [$table]) !== [];
    }
}
