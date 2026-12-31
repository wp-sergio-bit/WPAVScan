# wptriage: WordPress Malware Triage Scanner

**Find out what happened to a hacked WordPress site without touching it.**

wptriage is a free, read-only command-line scanner for WordPress incident response. In one pass it shows what differs from the official release, which code nobody can vouch for, and what is hiding in the database where file scanners never look.

[![License: GPL v2+](https://img.shields.io/badge/license-GPL--2.0--or--later-blue.svg)](LICENSE)
![PHP 7.4+](https://img.shields.io/badge/PHP-7.4%2B-777bb4.svg)
![Read-only](https://img.shields.io/badge/site%20access-read--only-2ea44f.svg)

## Why wptriage

Most malware scanners match signatures, and attackers change signatures every week. wptriage takes a different approach.

- **It proves files clean instead of guessing.** Core, plugins, and themes are hashed against official WordPress.org releases. Anything identical is cleared, so you only review what is actually different.
- **It reads what code does, not what it is called.** A file manager is recognized because a visitor can make it list, write, and delete files, whatever its name. The same goes for uploaders, credential harvesters, and secret-token backdoors.
- **It treats hiding as evidence.** Any code written to hide itself is flagged as `OBFUSCATED-*`, whether it builds names one character at a time, escapes plain text, or packs data in layers.
- **It checks the database directly.** Hidden admins, application passwords, rogue cron jobs, and injected scripts are read from the tables, so filters planted in PHP cannot hide them.
- **It never runs the site's code.** WordPress is never loaded, files are parsed as text, and the database connection is read-only. Nothing is cleaned, moved, or modified.
- **It ships as one file.** Build a single `.phar`, copy it to the server, and run it. The only requirement is PHP 7.4 or newer.

## What a report looks like

Excerpt from a scan of a test site with planted samples:

```text
WordPress 7.1 (en_US), 18 plugins, 3 themes

 CRITICAL
  bywp-test.php:1
    Code logs a visitor in without a password [BEH-AUTO-LOGIN]
    > <?php require "wp-load.php"; wp_set_current_user(1); wp_set_auth_cookie(1);
  wp-config.php:104
    Code runs after WordPress is loaded in wp-config.php [CFG-WPCONFIG-TRAILING-CODE]
    > eval ( base64_decode ( 'eA==' ) ) ;
  wp-content/plugins/redirection/skim.js:1
    Card fields are read near a request to evil.invalid [JS-CARD-SKIMMER]
  wp-content/themes/twentytwentyfive/functions-extra.php:1
    Code serves different content to search engines [BEH-CLOAKING]
  wp-content/uploads/pic.gif
    Image file contains PHP code [INV-POLYGLOT]
 HIGH
  .htaccess:1
    .htaccess loads a custom script as the directory index [CFG-HTACCESS-DIRINDEX]
  wp-comments-posts.php
    File name imitates a WordPress core file [INV-CORE-TYPOSQUAT]

Findings: 8 critical, 8 high, 0 medium, 0 low, 0 info
Coverage: 10964 files, 10955 proven identical to official releases, 6 code and 1 JavaScript files analyzed

Verdict: strong signs of compromise. Preserve evidence before changing anything.
```

Each finding explains why it matters, and the report ends with a timeline of when flagged files changed. Use `--format=json` for automation.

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
| Unverified code | PHP in uploads and unknown folders, PHP under non-PHP names (including styles, fake archives, and short open tags), Perl, Python, shell, and server-side include files in uploads, doorway pages, double extensions, hidden files, MU-plugins, drop-ins, image/PHP polyglots, core-name typosquats, quarantined files, plugins that pretend to be part of WordPress. |
| Server config | `.htaccess` handlers that run images or every file as PHP, or run files as CGI scripts or server-side includes, malware lockout rules, source disclosure, symlink browsing, `DirectoryIndex` hijacks, weakened `php.ini` settings, `auto_prepend_file`, code after `wp-settings.php` in `wp-config.php`, rewrite rules that send spam URLs to a hidden folder, rogue sitemaps and `robots.txt`, HTML pages that redirect to another site at once. |
| Exposed files | Downloadable `debug.log`, SQL dumps, `wp-config.php` copies, and Duplicator logs, plus leftover installers, `searchreplacedb2.php`, and `emergency.php`. Their contents are never quoted. |
| Behavior | Hidden or request data reaching `eval`, even when the decoder's name is itself disguised. Request data reaching commands, includes, callbacks, or `unserialize`. Auto-login backdoors, cloaking, open REST and AJAX endpoints, password theft, mass mailers, SSH and cron persistence, stream-wrapper loaders, scripts that download code over themselves, and plugins that hide their own settings page. |
| Obfuscation | Any code written to hide itself: character-by-character strings, escaped text, generated names, indexed calls, split or packed data, and `goto` scrambling. |
| Attacker tools | Recognized by capability, not name: web file managers, uploaders, credential harvesters, droppers, secret-token backdoors, self-deleting scripts, and forged file dates. |
| JavaScript | Card skimmers, miners, hidden loaders or redirects, shuffled word lists, and obfuscated code added to the end of normal scripts. |
| Database | Privileged and recent accounts, application passwords, active sessions, escalated roles, risky default role, tampered URLs, malicious active plugin paths, payloads in options, posts, metadata, comments, cron, and snippets, plus spam content and hidden links. Triggers, events, and routines stored in the database, which can bring back a deleted admin account. |
| Known vulnerabilities | Installed core, plugin, and theme versions matched locally against the Wordfence Intelligence feed. Optional. |
| Vulnerable code | Request data reaching SQL, file reads, writes, and deletes, uploads, includes, or option names, and missing permission checks. Optional, with `--audit-code`. |
| YARA | Webshell rules run by an installed YARA program. Optional, with `--yara`. |
| Indicators | Updatable campaign rules in `rules/indicators.json`, each with a public source. |

Files proven identical to an official release skip behavior analysis, which removes most false positives.

## Tested against real malware

Every rule is measured on both malware and clean code.

- **Detection:** 98% of 1,060 unique executable PHP samples from a [public collection of malware caught on WordPress honeypots](https://github.com/stefanpejcic/wordpress-malware) are flagged, with each sample scanned at the path where it was found. The rules were developed against this collection, so expect lower detection on new malware.
- **False positives:** across 39,325 PHP files from WordPress core, 38 popular plugins, and 7 themes, with verification deliberately turned off, a single finding reaches high severity. With verification on, an unmodified site reports nothing.

You can reproduce both numbers with the scripts in [Development](#development).

## Usage

```text
wptriage scan <path> [options]

--format=text|json     Output format (default: text)
--output=<file>        Write the report to a file outside the scanned site
--min-severity=<s>     Lowest severity to show (default: low)
--fail-on=<s>          Exit 1 at or above this severity (default: high)
--level=1|2|3          Scan level (default: 1)
--paranoid             Same as --level=3
--yara                 Also run YARA rules on unverified files
--yara-rules=<path>    Use your own YARA rule file or folder. Implies --yara
--audit-code           Look for vulnerable code in plugins and themes
--no-db                Skip the database audit
--allow-remote-db      Allow a non-local DB_HOST from wp-config.php
--db-sqlite=<file>     Audit a SQLite copy of the WordPress tables
--since=<YYYY-MM-DD>   List unverified code changed on or after this date
--no-vulns             Skip the known-vulnerability check
--offline              Use cached reference data only
--cache-dir=<dir>      Reference data cache (default: ~/.cache/wptriage)
--no-color             Disable terminal colors
--progress             Print status to stderr even when it is not a terminal
--no-progress          Do not print scan status
```

In a terminal, scan status updates live on stderr. When stderr is redirected, wptriage stays silent unless you pass `--progress`, which prints plain log lines. The report on stdout is never affected.

### Scan levels

| Level | What changes |
| --- | --- |
| 1 (default) | Findings that are normal inside plugins and themes get a lower severity when no official release is available to compare with. |
| 2 | No lower severity. Expect false alarms from login, mail, and file-manager plugins. |
| 3, `--paranoid` | Level 2, plus weak signals (never above medium), code inside zip, tar, and gzip files, and files over 5 MB. |

Use level 2 or 3 when you already know the site was hacked and want to miss as little as possible.

### YARA

`--yara` needs [YARA-X](https://github.com/VirusTotal/yara-x) (`yr`) or YARA (`yara`) in your `PATH`. Everything else works without it. If you ask for YARA and it is missing, the report says the scan was incomplete.

The bundled rules are the PHP webshell rules by Arnim Rupp from [signature-base](https://github.com/Neo23x0/signature-base), under the [Detection Rule License 1.1](https://github.com/Neo23x0/signature-base/blob/master/LICENSE). Only files that could not be verified are checked.

### Vulnerable code

`--audit-code` looks for the way in rather than the malware. It checks every plugin and theme, including official releases, and rates each problem by who can reach it: visitors, any logged-in user, or administrators. Results use `VULN-*` rules and appear in their own section. They never affect the verdict or the exit code, because vulnerable code does not mean the site was hacked.

These are leads to review, not confirmed vulnerabilities. XSS is not covered yet.

### Finding the entry point

To find the likely entry point, set a free [Wordfence Intelligence](https://www.wordfence.com/threat-intel/) API key. The feed is downloaded and matched locally, so nothing about your site is sent. Vulnerable versions are reported as possible entry points, never as proof of compromise.

```bash
export WORDFENCE_API_KEY=your_key
php bin/wptriage scan /var/www/example --since=2026-11-01
```

| Exit code | Meaning |
| --- | --- |
| 0 | Nothing at the fail-on level, and the scan was complete |
| 1 | Findings at or above the fail-on level. `--audit-code` results do not count |
| 2 | Usage or runtime error |
| 3 | Nothing at the fail-on level, but the scan was **incomplete** |

## Safety model

- Site files are parsed as text or PHP tokens. They are never included or evaluated.
- Symlinks are not followed.
- `wp-config.php` is treated as untrusted. Only literal values are read, non-local database hosts need explicit approval, and `LOAD DATA LOCAL` is disabled.
- Database access uses a read-only transaction, and the client accepts only single `SELECT` statements.
- Serialized data is decoded with classes disabled.
- Hidden function names are worked out with a few built-in text functions and strict size limits. Decoded code is never run.
- Secrets such as application password hashes and session tokens never appear in reports.
- Terminal escape sequences in file names and evidence are stripped.

## Known limitations

> **Status: v0.2, early release.** The MySQL connection has been tested on MySQL 5.7, and the check for stored database code on MariaDB 11.8. Treat findings as leads for an investigator, and treat a quiet result as "nothing found", not "clean".

- Premium and custom code has no public reference, so it can only be checked by behavior.
- Malware checks follow data within one function only. `--audit-code` also follows it between functions and files, but not through hooks with computed names, and it cannot judge custom token or signature checks.
- At level 1, JavaScript and other non-PHP files over 5 MB are skipped without a notice. Level 3 reads them.
- Archives in rar, 7z, bz2, and xz format, and archives inside archives, are not opened. Level 3 reports this as a gap.
- Real archives with PHP inside are normal, so only level 3 looks into them. A `.sql` file counts as hidden PHP only when it starts with PHP.
- The database user needs the `TRIGGER`, `EVENT`, and `EXECUTE` privileges to see stored code. Without them, the report says so and the scan counts as incomplete.
- Determined attackers can write code that static analysis will not catch.
- Core checksums from WordPress.org are MD5.
- Multisite audits cover only the main site tables.
- JavaScript analysis looks for specific high-signal patterns and does not execute or deobfuscate code.
- File dates can be forged, and copied or restored sites may show the copy date.

## Version history

See [CHANGELOG.md](CHANGELOG.md) for what changed in each version, and the [releases page](https://github.com/wpmalware-removal/wordpress-malware-triage-scanner/releases) for downloads.

## Need a hand with a hacked site?

wptriage tells you what is wrong. Fixing it safely is the harder part: removing every backdoor, closing the entry point, and getting the site off blocklists without breaking it.

If you would rather hand that off, [WP Malware Removal](https://wpmalware-removal.com/) offers fixed-price WordPress malware cleanup, done by hand by the maintainer of this tool. See the [security services](https://wpmalware-removal.com/wordpress-security-services) or [get help with a hacked site](https://wpmalware-removal.com/contact).

## Development

```bash
php tests/run.php
php tests/clean-site.php /path/to/unmodified/wordpress
php tests/benchmark.php /path/to/malware-samples
```

`clean-site.php` measures false positives on official packages, and `benchmark.php` measures detection on a sample collection. Run both when changing a rule. The benchmark reads samples as text and never executes them.

Test samples are inert strings that are parsed but never executed. Please do not submit live malware samples.

Issues and pull requests are welcome, especially new indicators with a public source and false-positive reports from real sites.

## License

GPL-2.0-or-later. See [LICENSE](LICENSE). The YARA rules in `rules/yara` are third-party work under the Detection Rule License 1.1.
