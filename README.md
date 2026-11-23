# wptriage

Read-only compromise triage for WordPress. It answers three questions during an incident:

1. **What differs from the official release?** Core, plugins, and themes are compared with WordPress.org.
2. **What code can nobody vouch for?** Unverified code in places attackers favor is listed, even when it looks clean.
3. **What is hiding where file scanners do not look?** Admins, roles, options, cron, and stored snippets are read directly from the database.

wptriage never loads WordPress and never executes code from the scanned site. It does not clean, quarantine, or modify anything.

> **Status: v0.1, early release.** The MySQL connection has been tested on MySQL 5.7 only. Treat findings as leads for an investigator, and treat a quiet result as "nothing found", not "clean".

## Quick start

Requires PHP 7.4+ with `tokenizer` and `json`. `curl` is needed for checksums, `mysqli` for the database audit, and `zip` for theme verification.

```bash
git clone https://github.com/wpmalware-removal/wordpress-malware-triage-scanner.git
cd wordpress-malware-triage-scanner
php bin/wptriage scan /var/www/example
```

Build a single-file version to copy to a server:

```bash
php -d phar.readonly=0 build/build-phar.php
php dist/wptriage.phar scan /var/www/example
```

Keep the tool and its reports outside the site. wptriage refuses to write a report or cache inside the scanned directory.

## What it checks

| Layer | Examples |
| --- | --- |
| Integrity | Modified, missing, or extra core files. Plugins via official checksums. Themes via official release zips. |
| Unverified code | PHP in uploads, double extensions, hidden files, MU-plugins, drop-ins, PHP in asset folders, PHP inside media files. |
| Server config | `.htaccess` handlers that run images as PHP, `auto_prepend_file`, rules targeting search engines. |
| Behavior | Request data reaching `eval`, commands, includes, or callbacks. Obfuscated function names. Plugin hiding. Admin creation. Remote content served as JavaScript. |
| Database | Privileged and recent accounts, escalated roles, risky default role, tampered URLs, malicious active plugin paths, payloads in options, posts, cron, and snippets. |
| Indicators | Updatable campaign rules in `rules/indicators.json`, each with a public source. |

Files proven identical to an official release skip behavior analysis, which removes most false positives.

## Usage

```text
wptriage scan <path> [options]

--format=text|json     Output format (default: text)
--output=<file>        Write the report to a file outside the scanned site
--min-severity=<s>     Lowest severity to show (default: low)
--fail-on=<s>          Exit 1 at or above this severity (default: high)
--no-db                Skip the database audit
--allow-remote-db      Allow a non-local DB_HOST from wp-config.php
--db-sqlite=<file>     Audit a SQLite copy of the WordPress tables
--offline              Use cached reference data only
--cache-dir=<dir>      Reference data cache (default: ~/.cache/wptriage)
--no-color             Disable terminal colors
--progress             Print status to stderr even when it is not a terminal
--no-progress          Do not print scan status
```

In a terminal, scan status updates live on stderr. When stderr is redirected, wptriage stays silent unless you pass `--progress`, which prints plain log lines. The report on stdout is never affected.

| Exit code | Meaning |
| --- | --- |
| 0 | Nothing at the fail-on level, and the scan was complete |
| 1 | Findings at or above the fail-on level |
| 2 | Usage or runtime error |
| 3 | Nothing at the fail-on level, but the scan was **incomplete** |

## Safety model

- Site files are parsed as text or PHP tokens. They are never included or evaluated.
- Symlinks are not followed.
- `wp-config.php` is treated as untrusted. Only literal values are read, non-local database hosts need explicit approval, and `LOAD DATA LOCAL` is disabled.
- Database access uses a read-only transaction, and the client accepts only single `SELECT` statements.
- Serialized data is decoded with classes disabled.
- Terminal escape sequences in file names and evidence are stripped.

## Known limitations

- Premium and custom code has no public reference, so it can only be checked by behavior.
- Taint tracking stays within a function and does not follow data across files.
- Determined attackers can write code that static analysis will not catch.
- Core checksums from WordPress.org are MD5.
- Multisite audits cover only the main site tables.
- JavaScript files are not analyzed yet.

## Development

```bash
php tests/run.php
```

Test samples are inert strings that are parsed but never executed. Please do not submit live malware samples.

## License

GPL-2.0-or-later. See [LICENSE](LICENSE).
