# Version history

Changes that users of WPAVScan will notice. Downloads for each version are on the [releases page](https://github.com/wpmalware-removal/WPAVScan/releases).

## [Unreleased]

### Changed

- The scanner is now called WPAVScan. It was called wptriage up to version 0.2.0, and those downloads keep the old file name. If you have scripts that use it, update these names:
  - The command is `bin/wpavscan`, and the single-file version is `wpavscan.phar`.
  - In JSON reports, `tool.name` is `wpavscan`.
  - The default cache folder is `~/.cache/wpavscan`. You can delete `~/.cache/wptriage`.
  - The PHP namespace is `WPAVScan`.

## [0.2.0] - 2026-12-31

### Added

- Hidden `eval` payloads are rated critical even when the name of the decoding function is itself disguised.
- PHP is found inside styles, scripts, fonts, and fake archives, including code that uses the short open tags `<?=` and `<?`.
- `.htaccess` rules that run files as CGI scripts or server-side includes, or that run every file as PHP, are reported.
- Perl, Python, shell, and other script files in uploads are reported.
- Database triggers, events, and stored routines are checked. They can bring back a deleted admin account after a cleanup.

### Changed

- If the database user lacks the `TRIGGER`, `EVENT`, or `EXECUTE` privilege, the scan counts as incomplete. A site with no findings then returns exit code 3 instead of 0.

## [0.1.0] - 2026-12-27

First public release.

- Verifies core, plugins, and themes against official WordPress.org releases.
- Finds backdoors, webshells, and obfuscated code by what the code does.
- Checks the database for hidden admins, rogue cron jobs, and injected scripts.
- Checks `.htaccess`, `php.ini`, and `wp-config.php` for malicious settings.
- Reports publicly exposed files such as logs, SQL dumps, and config copies.
- Shows a timeline of when flagged files changed, and can write the report as JSON.
- Optional: deeper scan levels, YARA rules, known vulnerable versions, and vulnerable-code checks.

[Unreleased]: https://github.com/wpmalware-removal/WPAVScan/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/wpmalware-removal/WPAVScan/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/wpmalware-removal/WPAVScan/releases/tag/v0.1.0
