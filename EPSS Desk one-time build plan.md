# EPSS Desk: one-time build plan

Orgito Leka, December 2026

## Goal

One desktop program that takes a list of vulnerabilities from any source and answers one question: what should be fixed first, and why. It combines the useful ideas from the tools found in the search into the existing `epss_desk.py`.

It is built once with a fixed scope. Anything not listed for version 1.0 stays out.

## What each source contributes

| Source | Idea to take | In version 1.0 |
| --- | --- | --- |
| EPSS Desk (current file) | Lookup, report import, top list, history chart, CSV export | Yes, as the base |
| EPSS Viewer | Distribution curve showing where a CVE sits | Yes |
| CVE Prioritizer | CVSS, EPSS and KEV combined into a priority | Yes, VulnCheck optional |
| whitfieldsdad/epss | Historical analysis, biggest score changes | Yes, two chosen dates |
| alilleybrinker/epss | Command-line access | Yes |
| SecTools | SBOM workflow | Import of CycloneDX files only |
| EPSS MCP | Let an AI assistant query the data | Yes, read-only |
| DanishRecon | Scanning and scan findings | Import of results only |

Scanning stays outside the program. Existing scanners already do it well, and leaving it out means EPSS Desk never touches a target.

Write new code and use these projects as references. Check a project’s license before copying anything from it.

## Features

- **Input:** pasted text, text or CSV or JSON or XML reports, Nmap and Nuclei output, CycloneDX SBOMs.
- **Enrichment:** EPSS score and percentile, CVSS and description from NVD, CISA KEV status.
- **Priority:** a clear label per CVE with the reason shown next to it.
- **Views:** results table, CVE detail panel, 30-day history, distribution curve, changes between two dates.
- **Output:** CSV, JSON and a standalone HTML report.
- **Automation:** command line and a read-only MCP server.

## Priority rules

The first matching rule wins. Thresholds are editable defaults chosen for this plan, not an official standard.

| Priority | Rule | Suggested action |
| --- | --- | --- |
| 1 | Listed in CISA KEV | Fix now |
| 2 | EPSS at least 0.1 and CVSS at least 7.0 | Fix soon |
| 3 | EPSS at least 0.1 only | Review exposure |
| 4 | CVSS at least 7.0 only | Schedule |
| 5 | Everything else | Normal patch cycle |

Missing data is shown as unknown and never treated as zero.

## Design

Python, with PySide6 for the interface and SQLite as a local cache. The core has no interface code, so the window, command line and MCP server all use the same logic.

```
epss_desk/
  core/     sources, cache, importers, priority, reports
  gui/      main window, table, charts
  cli.py
  mcp.py
tests/
```

- NVD limits request rates, so results are cached and an optional API key is supported.
- The daily EPSS file and KEV list are downloaded once a day and reused offline.
- API keys come from environment variables, never from the source code.
- Imported files are treated as untrusted: size limits, safe XML parsing, and escaped text in HTML reports.

## Build order

1. Core: EPSS, KEV, NVD, cache and priority rules, with tests.
2. Command line, to prove the core works.
3. Importers for each report format, tested on sample files.
4. Window: table, filters and detail panel.
5. Charts and date comparison.
6. HTML report and MCP server.
7. Packaging for Windows and Linux, plus a README.

## Done when

- A mixed report of 500 CVEs imports and gets a priority without crashing.
- Log4Shell (CVE-2021-44228) comes out as priority 1.
- The program still opens and shows cached data with no internet.
- The command line and window give identical results for the same input.
- All tests pass on a clean install.
