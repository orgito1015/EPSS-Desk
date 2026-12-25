# EPSS Desk: upgrade plan

Based on [PRODUCT_EVALUATION.md](PRODUCT_EVALUATION.md). Status is as of 2026-12-25.

## Done in 1.1.0

| Item | What was built | How it was checked |
| --- | --- | --- |
| GUI interaction tests | Clicks on Rank, filters, search, priority list, Accept risk, Export, Cancel, failed job | `tests/test_gui.py`, real clicks and typing (QTest) |
| Dark and light theme check | Rows must not set their own text colour, and tints must be translucent | Regression test for the white-on-pale-row bug, in both palettes |
| CI on Windows and Linux | GitHub Actions: Python 3.10 and 3.13 on both systems, plus a Windows build job | `.github/workflows/ci.yml`. **Not yet run on GitHub**, because the repository isn't published |
| WAL mode and retries | Write-ahead log, busy timeout, retry with back-off for locked writes | Tests for WAL mode, retry behaviour, two connections on one file |
| Cancellation and progress | Cancel button; progress bar (busy or fraction); cancel stops rate-limit waits at once | Tests for cancel during a run, during a wait, and in the window |
| File logging and config file | Rotating log in the data folder; `config.json` for thresholds, flags, timeouts, log level, with validation | Tests for defaults, overrides, bad values, unknown keys, bad JSON, log file |
| Nessus and OpenVAS import | `.nessus` and OpenVAS XML reports | Sample files and tests with host and port context |
| SARIF output | SARIF 2.1.0 for code-scanning tools | Test on the document structure and levels |
| CI gate | `rank --fail-on N` exits with code 3 when a CVE at priority N or higher is present | Tests for exit codes 0 and 3 |
| Packaging | PyInstaller build (`packaging/epss_desk.spec`), about 120 MB, folder build | Built here; `EPSS-Desk.exe --version` works; the window stays open on start |
| Licence | MIT (`LICENSE`) | **Chosen by me as a default.** Change it if you want another licence |

Test count: 48 before this round, 83 now.

## Done in 1.2.0

| Step | Status | What exists now | Honest limit |
| --- | --- | --- | --- |
| 1. Validate the priority rules | Done, with a weak result | `epss-desk validate` and `docs/VALIDATION_REPORT.md`. Real archives, six monthly snapshots. | EPSS only (CVSS history is not in the feeds). Circular: EPSS partly reflects exploitation, as KEV does. Few months of data. |
| 2. Public exploit signal | Done | ExploitDB index refreshed by `update`; column and reason text. | Counts exploit links, not quality. Not in the rules. |
| 3. Real scanner exports | Partly | Samples for Tenable, Qualys, Trivy and Grype, all importing their CVEs; tests check them. | Written from documented layouts. Real exports from those tools not tested. |
| 4. Ticket export | Done | `--format tickets` / `*.tickets.csv`; window export option. | Jira and GitLab column names are documented; not tested by importing into a live Jira or GitLab. |
| 5. Offline bundle | Done | `bundle export` / `bundle import`, checksum, table check, newer-wins merge. | Not tested on a real air-gapped machine. |
| 6. First-run guide and accessibility | Partly | "Start here" guide; accessible names on main controls. | No screen-reader run. |
| 7. Linux desktop test | Not done | CI runs Linux tests. | No real Linux desktop available here. |

## Next: version 1.3 (proposed)

- **Act on the back-test.** Decide, with numbers from VALIDATION_REPORT.md, whether the priority 2 and 3 threshold (EPSS 0.1) should change. This is your decision. Options: raise the threshold, or add a top-N cap per month.
- Screen-reader pass and a Linux desktop test (both need hardware or tools not available in this environment).
- Real exports from Qualys, Tenable, Trivy and Grype to replace the samples.
- Test the bundle on a second machine with no internet.

## Previous plan for 1.2 (for reference)

Ordered by value to users. These come from gaps 1 to 7 in the evaluation.

1. **Validate the priority rules.** Back-test: for CVEs added to KEV over the last year, how often did they already have priority 1, 2 or 3 at the time they were in the EPSS data? Publish the result in the README. This answers "is it right?"
2. **Public exploit signal.** Offline ExploitDB index, refreshed with `update`. Shown as a column and as a reason line. It does not change the priority rules until validated (step 1).
3. **Real scanner exports.** Sample files from Qualys, Tenable, Trivy and Grype, with tests that check each one imports the CVEs it contains.
4. **Ticket export.** CSV columns that Jira and GitLab import directly, with the reason in the description.
5. **Offline bundle.** Export the cache (scores, KEV, records) to one file, and import it on an air-gapped machine.
6. **First-run guide and accessibility check.** A short guided first rank in the window; a screen-reader pass on the main window.
7. **Linux desktop test** on a real distribution, not only in CI.

## Later: version 2.x (decisions needed first)

- **Asset and exposure input:** a simple asset list (name, internet-facing yes or no, owner) that changes the reason text, but not the rules, until validated.
- **Component-to-CVE matching for SBOMs:** needs OSV or similar data and a clear policy on false matches. A significant scope change.
- **Team mode:** an optional shared database or small server. A significant scope change; it competes with DefectDojo.
- **Code signing** for the Windows program. Needs a certificate, which costs money. This is the owner's decision.

## Risks I found and did not fix

- The NVD and CVE.org responses are trusted once received. Checking the schema would be stricter.
- The GUI and the command line share the cache file. WAL and retries reduce the risk of "database is locked" errors, but a heavy parallel use has not been load-tested.
- The packaged program is a console application, so double-clicking it opens a console window as well. This is needed for the command line. A separate windowed build would fix this.
