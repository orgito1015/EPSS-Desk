# Changelog

## 1.2.0 (2026-12-25)

### Added
- Public-exploit index from ExploitDB (about 34,000 CVE-exploit links), refreshed by `update`. Shown as a column and in the reason text. It does not change priorities.
- Priority back-test: `epss-desk validate` (and Tools > Back-test priority rules in the window). It checks, for past snapshot dates, whether high EPSS came before CISA KEV listings. Report: `docs/VALIDATION_REPORT.md`.
- Ticket export: `--format tickets` or a `*.tickets.csv` file, with Jira and GitLab column names and Jira priority names.
- Offline bundle: `epss-desk bundle export|import FILE`. Checksummed zip of the cached feeds. Decisions, settings and logs are not included. An older bundle never replaces newer data.
- Scanner export samples: Tenable CSV, Qualys host findings CSV, Trivy JSON, Grype JSON (written from their documented layouts, not captured from those tools).
- Window: a "Start here" guide on first run, accessible names on the main controls for screen readers, and an exploits column.

### Tests
- 107 tests (83 in 1.1.0). New file `tests/test_v12.py`.

### Not done
- Screen-reader testing with a real assistive technology has not been run.
- The Linux desktop test has not been run.
- The scanner samples have not been checked against real exports from those tools.

## 1.1.0 (2026-12-25)

### Added
- Nessus (`.nessus`) and OpenVAS / Greenbone XML import, with host and port context.
- SARIF 2.1.0 output (`--format sarif` or `-o file.sarif`) and a SARIF export in the window.
- CI gate: `rank --fail-on N` exits with code 3 when a CVE at priority N or higher is present.
- `config.json` in the data folder for thresholds, decision-flag limits, feed and record ages, NVD timeouts and log level. Validated with clear error messages. `epss-desk config` shows it.
- File logging: rotating `epss-desk.log`, no report contents recorded.
- Cancel button and progress bar in the window; Ctrl+C on the command line. Rate-limit waits end at once when cancelled.
- Packaged Windows program (`packaging/epss_desk.spec`, PyInstaller), about 120 MB, folder build.
- CI workflow for Windows and Linux (Python 3.10 and 3.13), plus a Windows build job.
- MIT licence.
- Product evaluation and upgrade plan in `docs/`.

### Changed
- The cache uses WAL mode, a busy timeout, and retries for locked writes, so the window and the command line can share it.
- EPSS daily-file decompression is capped in size (gzip bomb protection).
- Window buttons and tints: priority-row colours are now translucent, so text stays readable in dark and light Windows modes.
- The `progress` callback now receives `(message, fraction)`.

### Fixed
- Text was white on pale priority rows in dark Windows mode (reported from a screenshot).

### Tests
- 83 tests (48 in 1.0.0). New: window interaction and theme checks, cancellation, WAL and retries, config, logging, Nessus and OpenVAS, SARIF, CI gate, decompression limit.

## 1.0.0 (2026-12-25)

- First version: EPSS, CISA KEV and CVSS priority with reasons; importers for text, CSV, JSON, XML, Nmap, Nuclei and CycloneDX; date replay; scan comparison; decision log; history and distribution; CSV, JSON and HTML reports; command line; read-only MCP server; window; offline cache.
