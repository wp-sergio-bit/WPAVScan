<?php

namespace WPAVScan;

abstract class Database
{
    /** @return array<int,array<string,mixed>> */
    public function select(string $sql, array $params = []): array
    {
        if (!preg_match('/^\s*SELECT\b/i', $sql) || strpos($sql, ';') !== false) {
            throw new \LogicException('Only single SELECT statements are allowed.');
        }
        return $this->run($sql, $params);
    }

    abstract protected function run(string $sql, array $params): array;

    abstract public function tableExists(string $table): bool;
}
