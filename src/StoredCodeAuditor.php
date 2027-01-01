<?php

namespace WPAVScan;

/**
 * Looks for code stored in the database itself: triggers, scheduled events, and routines.
 * WordPress creates none of these. A trigger can restore a deleted admin account, and it
 * survives a full cleanup of files and tables.
 */
final class StoredCodeAuditor
{
    const MAX_OBJECTS = 200;
    const SENSITIVE = '(?:\d+_)?(?:users|usermeta|options)';

    private $db;
    private $prefix;
    private $report;

    public function __construct(Database $db, string $prefix, Report $report)
    {
        $this->db = $db;
        $this->prefix = $prefix;
        $this->report = $report;
    }

    public function audit(): void
    {
        if ($this->db->isSqlite()) {
            $this->guarded('triggers', function () {
                $this->triggers($this->db->select("SELECT name, tbl_name, '' AS timing, '' AS action, sql AS body FROM sqlite_master WHERE type = 'trigger' LIMIT " . (self::MAX_OBJECTS + 1)));
            });
            return;
        }
        $rights = null;
        $this->guarded('privileges', function () use (&$rights) {
            $rights = $this->rights();
        });
        $this->guarded('triggers', function () use ($rights) {
            $rows = $this->db->select('SELECT TRIGGER_NAME AS name, EVENT_OBJECT_TABLE AS tbl_name, ACTION_TIMING AS timing, EVENT_MANIPULATION AS action, ACTION_STATEMENT AS body'
                . ' FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA = DATABASE() LIMIT ' . (self::MAX_OBJECTS + 1));
            $this->visible('triggers', $rows, $rights, ['TRIGGER']);
            $this->triggers($rows);
        });
        $this->guarded('scheduled events', function () use ($rights) {
            $rows = $this->db->select('SELECT EVENT_NAME AS name, STATUS AS state, EVENT_DEFINITION AS body FROM information_schema.EVENTS WHERE EVENT_SCHEMA = DATABASE() LIMIT ' . (self::MAX_OBJECTS + 1));
            $this->visible('scheduled events', $rows, $rights, ['EVENT']);
            foreach ($this->limited('scheduled events', $rows) as $row) {
                $body = (string) $row['body'];
                $this->add('DB-EVENT', $this->changes($body) ? 'high' : 'medium', 'event', $row, 'Scheduled event ' . $row['name'] . ' runs SQL inside the database', $body, (string) $row['state'],
                    'WordPress does not use database events. Malware uses them to bring back accounts or settings.');
            }
        });
        $this->guarded('stored routines', function () use ($rights) {
            $rows = $this->db->select('SELECT ROUTINE_NAME AS name, ROUTINE_TYPE AS state, ROUTINE_DEFINITION AS body FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA = DATABASE() LIMIT ' . (self::MAX_OBJECTS + 1));
            $this->visible('stored routines', $rows, $rights, ['EXECUTE', 'CREATE ROUTINE', 'ALTER ROUTINE']);
            foreach ($this->limited('stored routines', $rows) as $row) {
                if ($row['body'] === null) {
                    $this->report->gap('The code of some stored routines is hidden from this database user, so it was not checked.');
                }
                $body = (string) $row['body'];
                $this->add('DB-ROUTINE', $this->changes($body) ? 'high' : 'low', 'routine', $row, 'Stored routine ' . $row['name'], $body, (string) $row['state'],
                    'WordPress does not use stored routines. They run only when a query, trigger, or event calls them.');
            }
        });
    }

    private function triggers(array $rows): void
    {
        foreach ($this->limited('triggers', $rows) as $row) {
            $table = (string) $row['tbl_name'];
            $body = (string) $row['body'];
            // The SQLite plugin for WordPress uses triggers to keep "last updated" columns current.
            if ($this->db->isSqlite() && preg_match('/\bBEGIN\s+UPDATE\s+\S+\s+SET\s+\S+\s*=\s*CURRENT_TIMESTAMP\s+WHERE\s[^;]*;\s*END\s*$/i', $body)) {
                continue;
            }
            $when = trim(strtolower($row['timing'] . ' ' . $row['action']));
            $this->add('DB-TRIGGER', $this->mentions($table) || $this->mentions($body) || $this->writesFile($body) ? 'high' : 'medium', 'trigger', $row,
                'Database trigger on ' . $table, $body, $when, 'WordPress does not create triggers. Malware uses them to bring back an admin account or setting after a cleanup.');
        }
    }

    private function add(string $rule, string $severity, string $type, array $row, string $title, string $body, string $detail, string $why): void
    {
        $this->report->add(new Finding($rule, $severity, 'database', $title, "db:{$type}/" . $row['name'], null, trim($detail . ' ' . self::redact($body)), $why));
    }

    private function mentions(string $sql): bool
    {
        return (bool) preg_match('/(?<![A-Za-z0-9_])' . preg_quote($this->prefix, '/') . self::SENSITIVE . '(?![A-Za-z0-9_])/i', $sql);
    }

    /** True for SQL that writes to accounts or settings, or that writes a file. */
    private function changes(string $sql): bool
    {
        return $this->writesFile($sql) || ($this->mentions($sql) && preg_match('/\b(?:INSERT|UPDATE|REPLACE|DELETE|PREPARE)\b/i', $sql));
    }

    private function writesFile(string $sql): bool
    {
        return (bool) preg_match('/\bINTO\s+(?:OUT|DUMP)FILE\b|\bsys_(?:exec|eval)\b/i', $sql);
    }

    /** Quoted text can hold password hashes and addresses, so only the shape of the SQL is shown. */
    private static function redact(string $sql): string
    {
        $safe = preg_replace('/\'(?:[^\'\\\\]|\\\\.|\'\')*+(?:\'|$)|"(?:[^"\\\\]|\\\\.|"")*+(?:"|$)|\b0x[0-9a-f]+|\/\*.*?(?:\*\/|$)|(?:#|--\s)[^\r\n]*/is', "'...'", $sql);
        return $safe === null ? '[not shown]' : $safe;
    }

    private function limited(string $label, array $rows): array
    {
        if (count($rows) > self::MAX_OBJECTS) {
            $this->report->gap('Only the first ' . self::MAX_OBJECTS . " database {$label} were checked.");
        }
        return array_slice($rows, 0, self::MAX_OBJECTS);
    }

    /** MySQL hides these objects without an error when the user lacks the privilege. */
    private function visible(string $label, array $rows, ?array $rights, array $needed): void
    {
        if ($rows === [] && $rights !== null && array_intersect($needed, $rights) === []) {
            $this->report->gap("Database {$label} may exist but be hidden: the database user does not appear to have the {$needed[0]} privilege.");
        }
    }

    /** @return string[] privileges of the current user on this whole database */
    private function rights(): array
    {
        $me = $this->db->select('SELECT CURRENT_USER() AS account, DATABASE() AS db_name')[0];
        $at = (int) strrpos((string) $me['account'], '@');
        $grantee = "'" . substr((string) $me['account'], 0, $at) . "'@'" . substr((string) $me['account'], $at + 1) . "'";
        $rights = [];
        foreach ($this->db->select('SELECT PRIVILEGE_TYPE AS privilege FROM information_schema.USER_PRIVILEGES WHERE GRANTEE = ?', [$grantee]) as $row) {
            $rights[] = strtoupper((string) $row['privilege']);
        }
        foreach ($this->db->select('SELECT PRIVILEGE_TYPE AS privilege, TABLE_SCHEMA AS pattern FROM information_schema.SCHEMA_PRIVILEGES WHERE GRANTEE = ?', [$grantee]) as $row) {
            if (self::matchesGrant((string) $row['pattern'], (string) $me['db_name'])) {
                $rights[] = strtoupper((string) $row['privilege']);
            }
        }
        return $rights;
    }

    /** Grants use LIKE patterns, such as wp\_site or client_%. */
    private static function matchesGrant(string $pattern, string $database): bool
    {
        $regex = '';
        for ($i = 0, $n = strlen($pattern); $i < $n; $i++) {
            if ($pattern[$i] === '\\' && $i + 1 < $n) {
                $regex .= preg_quote($pattern[++$i], '/');
            } else {
                $regex .= $pattern[$i] === '%' ? '.*' : ($pattern[$i] === '_' ? '.' : preg_quote($pattern[$i], '/'));
            }
        }
        return (bool) preg_match('/^' . $regex . '$/is', $database);
    }

    private function guarded(string $label, callable $check): void
    {
        try {
            $check();
        } catch (\Throwable $e) {
            $this->report->gap("Database {$label} could not be checked: " . Util::clean($e->getMessage(), 100));
        }
    }
}
