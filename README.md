# EPSS Desk

EPSS Desk tells you which vulnerabilities to fix first, and why.

A scan report can list hundreds of CVEs. CVSS says how bad each one could be, but not how likely it is to be exploited. EPSS Desk puts three signals side by side:

- **EPSS**: the estimated probability of exploitation in the next 30 days, from FIRST.
- **CISA KEV**: the catalogue of vulnerabilities known to be exploited.
- **CVSS**: severity, from NVD, or from the issuing CNA when NVD has no score.

Every CVE gets a priority from 1 (listed in KEV, fix now) to 5 (normal patch cycle), with the reason shown next to it.

EPSS Desk does **not** scan, exploit or patch anything. It reads results from other tools and contacts only public data sources. A priority is guidance: check whether the affected system is exposed and how much it matters.

## What it does

- **Input:** pasted text, text, CSV/TSV, JSON, XML, Nessus (`.nessus`), OpenVAS / Greenbone XML, Nmap XML and grepable/normal output, Nuclei JSON lines and text, and CycloneDX SBOMs.
- **Output:** table, CSV, JSON, a standalone HTML report, SARIF 2.1.0 for code-scanning tools, and ticket CSV for Jira and GitLab (`*.tickets.csv`).
- **Enrichment:** EPSS score and percentile, CVSS score with its source, description, and KEV status.
- **Priority:** the rules below, with a reason per CVE. Unknown data is marked as provisional, never treated as zero.
- **Replay a date:** show what EPSS and KEV would have said on the day a patching decision was made.
- **Compare:** what moved between two dates, or between two scans, and why ("added to KEV", "EPSS rose from 0.052 to 0.310").
- **Decision log:** record that you accepted, postponed or fixed a CVE. Later, EPSS Desk flags a decision when the evidence behind it has changed.
- **History and distribution:** 30-day EPSS history per CVE, and the EPSS score distribution with the CVE marked on it.
- **Output:** CSV, JSON, and a standalone HTML report (all imported text is escaped).
- **Automation:** a command line, and a read-only MCP server for AI assistants.
- **Offline:** everything downloaded is cached in SQLite and works without internet.

The importers can only rank CVEs that appear in the file or its vulnerability data. A CycloneDX SBOM that lists only components gives nothing to rank, and EPSS Desk says so. Matching components to CVEs is not part of version 1.0.

## Priority rules

The first matching rule wins. Thresholds are defaults chosen for this tool, not an official standard, and can be changed in `epss_desk/core/priority.py`.

| Priority | Rule | Suggested action |
| --- | --- | --- |
| 1 | Listed in CISA KEV | Fix now |
| 2 | EPSS ≥ 0.10 and CVSS ≥ 7.0 | Fix soon |
| 3 | EPSS ≥ 0.10 only | Review exposure |
| 4 | CVSS ≥ 7.0 only | Schedule |
| 5 | Everything else | Normal patch cycle |

**Missing data.** If EPSS or CVSS is unknown, every possible value is tried. If the outcome depends on the missing value, the CVE is shown with the more urgent priority and marked **provisional**, with the reason. For example, a CVE with EPSS 0.50 and no CVSS score shows priority 2 (provisional), because it becomes 2 if its CVSS is 7.0 or more.

**CVSS source.** Since April 2026, NVD no longer enriches every CVE, so many records have no NVD score. EPSS Desk uses NVD first. If NVD has no score, it uses the score the issuing CNA published on CVE.org, and shows which source it used (for example `CNA:chrome` or `ADP:CISA-ADP`).

## Install

Requires Python 3.10 or newer.

```
pip install -e .            # command line and MCP server, no third-party packages
pip install -e ".[gui]"     # adds the window (PySide6)
```

Or run it from the folder without installing:

```
python -m epss_desk            # opens the window
python -m epss_desk rank report.csv
```

Windows program, no Python needed on the target machine (built with PyInstaller, see `packaging/`):

```
pip install pyinstaller
pyinstaller --noconfirm packaging\epss_desk.spec
dist\EPSS-Desk\EPSS-Desk.exe          # opens the window; with arguments it runs the command line
```

Optional: set `NVD_API_KEY` in your environment to get NVD's higher rate limit. Without a key, NVD allows about 5 requests per 30 seconds, so the first run over many CVEs is slow. Results are cached for 7 days. The key is read only from the environment and is never stored in the cache or the code.

Cache location: `%LOCALAPPDATA%\EPSSDesk\cache.sqlite` on Windows, `~/.local/share/epss_desk/cache.sqlite` on Linux. Override with `--data-dir` or the `EPSS_DESK_HOME` environment variable.

## Command line

```
epss-desk update                         # download the daily EPSS file and the KEV list
epss-desk lookup CVE-2021-44228          # one or more CVEs
epss-desk lookup CVE-2021-44228 --as-of 2022-06-01

epss-desk rank report.txt scan.csv nmap.xml -o ranked.html
epss-desk rank report.json --max-priority 2 --format csv
epss-desk rank scan.nessus --format sarif -o results.sarif
epss-desk rank scan.nessus --fail-on 1      # exit code 3 if any fix-now CVE is present (CI gate)
epss-desk rank scan.nessus -o tickets.tickets.csv   # one row per CVE, ready for Jira or GitLab import
epss-desk validate -o docs/VALIDATION_REPORT.md     # back-test the EPSS rules against later KEV listings
epss-desk bundle export feeds.zip                   # copy cached feeds to a machine with no internet
epss-desk bundle import feeds.zip                   # merge them in (decisions and settings are not moved)
cat report.txt | epss-desk rank - --format json
epss-desk rank --text CVE-2019-0708 --offline

epss-desk history CVE-2021-44228 --days 30
epss-desk distribution --mark CVE-2021-44228

epss-desk changes --report report.txt --from 2024-01-01 --to 2026-12-01
epss-desk changes --scan-a last-month.csv --scan-b this-month.csv

epss-desk decide CVE-2021-44228 --accept --note "lab only"
epss-desk decide CVE-2023-4863 --postpone --until 2027-03-01 --note "waiting for vendor patch"
epss-desk decide CVE-2019-0708 --fixed
epss-desk decisions --flagged
```

`--offline` uses only the cache. `--refresh` re-fetches CVSS records. The command line and the window use the same engine, so the same input gives the same answers. The tests check this.

A daily `epss-desk update` (for example from Windows Task Scheduler or cron) keeps the EPSS file and KEV current. Otherwise the tool refreshes them itself when they are older than a day.

## The window

Paste CVE ids or add report files, then press **Rank**.

- The table is sorted by priority. Provisional values are marked `?`. Rows are coloured by priority.
- Filters: maximum priority, KEV only, and a text search.
- **Details** shows the reason, scores, CVSS vector, KEV due date and ransomware use, and the description. Buttons record a decision for the selected CVE.
- **30-day history** and **Distribution** are charts. The distribution uses a log scale and marks the selected CVE.
- **Decision log** lists every decision and whether its evidence has changed.
- **Tools** and the toolbar: update feeds, changes between two dates, compare two scans, and export what is visible.

## MCP server (read-only)

Add this to an MCP client's configuration:

```json
{
  "mcpServers": {
    "epss-desk": {
      "command": "python",
      "args": ["-m", "epss_desk", "serve-mcp"],
      "cwd": "C:/path/to/EPPS Desk"
    }
  }
}
```

It offers `lookup_cve`, `rank_cves`, `cve_history`, `epss_distribution` and `recent_kev`. It cannot record decisions or write report files. Network access is limited to the public feeds (FIRST, CISA, NVD, CVE.org). Use `"offline": true` in a call to read only the cache.

## Data sources

| Source | Used for | Address |
| --- | --- | --- |
| FIRST EPSS API | Scores; 30-day history; dated scores | `api.first.org` |
| FIRST daily EPSS file | Current scores for every CVE; distribution | `epss.cyentia.com/epss_scores-current.csv.gz` |
| EPSS daily archive | Scores for past dates the API does not have | `epss.cyentia.com/epss_scores-YYYY-MM-DD.csv.gz` |
| CISA KEV | Known-exploited status and dates | `cisa.gov` |
| NVD | CVSS, description, published date | `services.nvd.nist.gov` |
| CVE.org | CVSS fallback from the CNA or ADP | `cveawg.mitre.org` |

Your reports and your machine are not sent anywhere. Requests carry CVE ids only, plus your NVD key in a header if you set one.

## Asset list (optional)

A CSV that adds the owner and exposure of your hosts to the reason text. Put it in the data folder as `assets.csv`, or pass another file with `rank --assets FILE`. The window and the command line both read it.

```
name,internet_facing,owner
db01,yes,Data team
10.0.0.5,no,
web-frontend,yes,Web team
```

- `name` is required: the host name, IP or image name as it appears in your scan.
- `internet_facing` is optional: `yes`, `no`, or blank for unknown.
- `owner` is optional.

A finding matches an asset when the name is one whole token in the location the importer recorded (for example `db01:443` for Nessus, or the host in a URL). Matching is text-based and case-insensitive, so a host the report does not name cannot match. A bad file is refused with a message that gives the line; the program then runs without the list and says so.

**The list never changes a priority, a sort order or the `--fail-on` exit code.** It only adds a note such as `asset db01 (internet-facing, owner Data team)` to the reason. The reason for changing the rules is the back-test, and that is not done yet.

## Settings and logs

On first use the program writes `config.json` into the data folder, with every setting and its default:

```
epss-desk config        # shows the settings in use, and the file and log locations
```

What you can change: the priority thresholds (`thresholds`), the decision-flag limits (`decision_flags`), how old cached data may be before it is refreshed (`feeds`, `records`), NVD timeout and request spacing (`nvd`), and the log level (`logging`). A wrong value stops the program with a message that names the setting. The NVD API key is never read from this file.

Every run appends to `epss-desk.log` in the data folder (rotating, about 1 MB, three old copies kept). The log records counts, feed updates and errors. It never records report contents.

Cancelling: the window's **Cancel** button stops a running job. Data already fetched stays in the cache, so the next run continues from there. On the command line, Ctrl+C does the same and exits with code 130.

## Limits and honest notes

- **Replay coverage.** The FIRST API has no EPSS scores for some past dates. EPSS Desk then uses the daily archive. If neither has the date, the result says so: "no EPSS score for <date>".
- **Replay is partial.** EPSS and KEV are replayed. CVSS and descriptions are current, because historical CVSS is not part of the feeds used. The output says this.
- **Priority is guidance.** It does not know your exposure, your compensating controls, or your business impact.
- **Imports are untrusted.** Files are limited to 25 MB and 50,000 CVEs. XML with a DTD or entity declarations is refused. HTML output escapes all text.
- **Platforms.** Windows: tested locally and packaged. Linux: tested in CI, not yet on a real desktop. macOS: not supported.
- **The priority rules are back-tested, and the result is weak at the priority 2 and 3 level.** See [docs/VALIDATION_REPORT.md](docs/VALIDATION_REPORT.md): at EPSS 0.1, about 15,700 CVEs qualify per month, and about 4 of them are added to KEV within 30 days. EPSS also rises partly because of exploitation, so a high score before a KEV listing does not prove prediction. The back-test does not change the rules; that is a decision for you.
- **Public exploits** (ExploitDB) are shown as a column and in the reason text. They do not change the priority, until the back-test shows they should.

## Project layout

```
epss_desk/
  core/      sources, cache, importers, priority rules, engine, reports  (no interface code)
  gui/       window, charts, background jobs
  cli.py     command line
  mcp.py     read-only MCP server
tests/       unit and end-to-end tests (offline, with fixture data)
samples/     example reports for every importer
```

## Tests

```
python -m unittest discover -s tests -t .
```

The tests run offline (125 tests). They use fixture data that cover the rules, every importer, the CVSS fallback, replay, change explanations, the decision log, the MCP server, the command line, the CI gate, SARIF, the config file, logging, WAL and retries, cancellation, a 500-CVE report, and the window: real clicks and typing, a background job, cancel, export, and a dark and light theme check. GUI tests are skipped if PySide6 is not installed.

CI (`.github/workflows/ci.yml`) runs the tests on Windows and Linux with Python 3.10 and 3.13, and builds the Windows program.

## Documents

- [PRODUCT_EVALUATION.md](docs/PRODUCT_EVALUATION.md): competitor comparison, the questions a new user asks, and the gaps.
- [VALIDATION_REPORT.md](docs/VALIDATION_REPORT.md): the priority back-test, with the real numbers and its limits.
- [UPGRADE_PLAN.md](docs/UPGRADE_PLAN.md): what was done, and what comes next.
- [CHANGELOG.md](CHANGELOG.md).

## Licence

MIT. See [LICENSE](LICENSE).
