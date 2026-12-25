# EPSS Desk: product evaluation

Date: 2026-12-25. Version evaluated: 1.0.0 plus the changes in 1.1.0 (see CHANGELOG.md).

## Update for 1.2.0 (2026-12-25)

Gaps closed in 1.2.0 (details in UPGRADE_PLAN.md): public-exploit signal (gap 2), ticket export (gap 5), offline bundle (gap 6), back-test of the priority rules (gap 1; the result is weak at the priority 2 and 3 level), and scanner samples for Tenable, Qualys, Trivy and Grype (gap 7, partly: samples only). Still open: multi-user work, asset context, SBOM matching, Linux desktop and screen-reader checks.

The matrix below is the 1.1.0 snapshot. Cells for 1.2 features: exploit signal, ticket export, offline bundle and back-test are now "Yes" for EPSS Desk.

## How this evaluation was done

- **Competitor research:** web search of public project pages, PyPI and vendor documentation (sources at the end). Where a search did not confirm a feature, the matrix says "not verified". Nothing is assumed.
- **Questions:** the questions a first-time user would ask are answered below from the product itself and the tests. **No real users were interviewed.** Treat the answers as an expert desk review, not market research. The next real check is to give the program to 5 to 10 analysts and watch where they stop.

## Competitors found

| Tool | What it is | Relevant to us |
| --- | --- | --- |
| [CVE Prioritizer](https://pypi.org/project/cve-prioritizer/) (open source, CLI) | Combines CVSS, EPSS and KEV; tiers by quadrant; CSV output | Closest match. Imports Nessus and OpenVAS reports; optional VulnCheck data |
| [SploitScan](https://github.com/xaitax/SploitScan) (open source, CLI) | CVE lookup with public-exploit sources (GitHub, ExploitDB, Packet Storm, Nuclei) plus EPSS and KEV | Adds exploit availability, which we lack. Imports Nessus, Nexpose, OpenVAS |
| [VulnParse-Pin](https://pypi.org/project/VulnParse-Pin/) | Scanner imports with ExploitDB scoring | Same gap as SploitScan |
| [DefectDojo](https://docs.defectdojo.com/triage_findings/finding_scoring/epss_kev/) | Vulnerability management platform. EPSS/KEV prioritisation is documented as a Pro (paid) feature | Team workflow, ticketing, multi-user. Different market |
| [Dependency-Track 5.1](https://dependencytrack.org/news/dependency-track-5-1) (OWASP) | SBOM analysis; KEV mirroring and filters | Matches components to CVEs. We do not |
| jgamblin EPSS-MCP, firetix vulnerability-intelligence MCP | MCP servers for AI assistants (EPSS, CVSS, exploit lookups) | Ours is read-only and narrower in tools |
| epss-py, epss-client, Hoplite EPSS-CLI, alilleybrinker/epss, whitfieldsdad/epss | Libraries or small CLIs for EPSS lookups | Lookups only; no combined priority, no reports |
| VulnPrior | Named in our original plan | **Not verified.** The search found no project by that name |

## Feature matrix

"Yes" means confirmed in the project's own docs or code. "Partial" means limited. "No" means not present. "Not verified" means the research could not confirm it.

| Capability | EPSS Desk 1.1 | CVE Prioritizer | SploitScan | DefectDojo OSS | DefectDojo Pro | Dependency-Track 5.1 |
| --- | --- | --- | --- | --- | --- | --- |
| EPSS + KEV + CVSS in one priority | Yes | Yes | Partial (EPSS, KEV, exploits) | Not verified (documented as Pro) | Yes | Partial (KEV view, EPSS view) |
| Reason shown per CVE | Yes | Not verified | Not verified | No | Not verified | No |
| Missing data shown as unknown, provisional flag | Yes | Not verified | Not verified | Not verified | Not verified | Not verified |
| Shows which CVSS source was used (NVD or CNA fallback) | Yes | Partial (NVD) | Not verified | Not verified | Not verified | Not verified |
| Nessus import | Yes (1.1) | Yes | Yes | Yes | Yes | No (SBOM) |
| OpenVAS import | Yes (1.1) | Yes | Yes | Yes | Yes | No |
| Nmap, Nuclei import | Yes | No | No | Not verified | Not verified | No |
| SBOM import (CVE list only) | Yes | No | No | Not verified | Not verified | Yes (matches components) |
| Matches SBOM components to CVEs | **No** | No | No | Not verified | Not verified | Yes |
| Public exploit availability | **No** | No | Yes | No | Yes (threat intel) | Not verified |
| Replay a past date | **Yes** (unique in this set) | No | No | No | No | No |
| Compare two scans with reasons | Yes (1.0) | No | No | Not verified | Not verified | Not verified |
| Decision log that flags changed evidence | Yes (1.0) | No | No | Not verified | Not verified | Not verified |
| Desktop window | Yes (Windows, Linux) | No | No | No (web) | No (web) | No (web) |
| CLI | Yes | Yes | Yes | No | No | No |
| MCP server | Yes (read-only) | No | No | No | No | No |
| CI gate (exit code) | Yes (1.1) | Not verified | Not verified | Not verified | Not verified | Not verified |
| SARIF output | Yes (1.1) | No | No | Not verified | Not verified | Not verified |
| Offline cache | Yes | Not verified | Partial (local CVE DB, several GB) | Self-hosted | Cloud | Self-hosted |
| Multi-user, roles, ticketing | **No** | Not verified | Not verified | Yes | Yes | Not verified |
| Asset or exposure context | **No** | No | No | Yes | Yes | Partial |
| Packaged Windows app | Yes (1.1, PyInstaller) | Not verified (pip install) | Not verified (pip install) | No | No | No |
| Config file | Yes (1.1) | Not verified | Not verified | n/a | n/a | n/a |
| File logging | Yes (1.1) | Not verified | Not verified | n/a | n/a | n/a |
| Automated tests and CI | Yes (83 tests, CI on Windows and Linux) | Not verified | Not verified | n/a | n/a | n/a |
| Licence | MIT | Not verified | Not verified | OSI-approved (per DefectDojo) | Commercial | Not verified |

## Questions a first-time user would ask

**1. Can I trust the priority?**
Partly. The rules are simple, documented in the README and in code, and every CVE shows its reason. Missing data is never silently treated as low. What's missing: **no validation.** We have not tested whether priority 1 actually predicts exploitation better than CVSS alone. Gap, high priority.

**2. Does it read my scanner's output?**
For Nessus, OpenVAS, Nmap, Nuclei, CSV, JSON, generic XML and CycloneDX, yes. For Qualys, Tenable and Trivy/Grype exports: generic CSV and JSON work if CVE ids are present, but **we have not tested real exports from those tools.** Gap, medium.

**3. Will it tell me why something is urgent?**
Yes. The reason line lists KEV date, EPSS value, CVSS value and its source.

**4. Does it work on a network with no internet?**
Yes, after one online update. The cache keeps scores and KEV. What's missing: **no way to carry the data into an air-gapped network** (no export or import of the cache). Gap, medium for government and industrial users.

**5. Can my team use it together?**
No. It's one user on one machine, with a local decision log. Teams would need a shared server or a database. Out of scope for 1.x; this is the main reason people choose DefectDojo instead.

**6. Can it run in our pipeline?**
Yes, since 1.1: `epss-desk rank report.nessus --fail-on 1 --format sarif -o out.sarif` exits with code 3 if a fix-now CVE is present and writes SARIF for code-scanning tools.

**7. Is my data safe?**
No telemetry. Only public CVE ids leave the machine. Logs record counts and errors, never report contents. HTML output escapes all text. The MCP server cannot write decisions or files. Imports are size-limited and refuse XML with a DTD. Remaining risk: a very large compressed EPSS download could expand large in memory. This is noted in the plan.

**8. Does it tell me if a public exploit exists?**
No. SploitScan and VulnParse-Pin do this, and many analysts treat exploit availability as a key signal. **Gap, high priority for 1.2.**

**9. Does it know about my assets?**
No. A CVE on an internet-facing server and one on a lab machine get the same priority. The tool says so in the README. Gap, medium; needs an asset list input.

**10. Can I send findings to a ticket system?**
Only through CSV or JSON export. No direct Jira, GitLab or DefectDojo integration. Gap, medium.

**11. How does it handle large inputs?**
Tested with 500 CVEs. Imports are capped at 50,000 CVEs and 25 MB. A first run against NVD without an API key is slow (about 6.5 seconds per CVE) because of NVD's rate limit. The window shows progress and a cancel button. Cached results make later runs fast. A larger test (5,000+ CVEs) is still needed.

**12. Does it run on my computer?**
Windows: built and smoke-tested here as a packaged program (`EPSS-Desk.exe`, about 120 MB). Linux: tested in CI, not yet on a real Linux desktop. macOS: not supported.

**13. Is it maintained and can I reuse it?**
MIT licence now, CHANGELOG, CI on Windows and Linux. Maintenance depends on the owner.

**14. Can I learn it without help?**
The window shows reasons next to each CVE, and the README covers the commands. There's no first-run guide inside the window. Gap, low.

**15. Is it accessible and translated?**
Not addressed. The interface is English only and has not been checked with a screen reader. Gap, low to medium depending on users.

## Gaps, ranked

| # | Gap | Why it matters | Where |
| --- | --- | --- | --- |
| 1 | No validation of the priority rules | Users will ask "is it right?" | 1.2: back-test against KEV additions |
| 2 | No public exploit signal | Competitors have it; analysts expect it | 1.2: ExploitDB CSV, offline |
| 3 | No asset or exposure context | Same CVE, different urgency | 1.3: asset list input |
| 4 | Single user only | Teams won't adopt without sharing | Later: optional server mode |
| 5 | No ticket export or integration | Findings must reach the team's tracker | 1.2: Jira and GitLab CSV import formats |
| 6 | No offline bundle export and import | Air-gapped users are blocked | 1.2 |
| 7 | Real scanner exports untested (Qualys, Tenable, Trivy, Grype) | Imports may silently find nothing | 1.2: sample files from each tool |
| 8 | Component-to-CVE matching for SBOMs | Users expect SBOMs to produce results | 2.0 (needs OSV data) |
| 9 | Linux and macOS not tested on real desktops | Support claims are unproven | Next: Linux desktop test |
| 10 | No code signing for the Windows program | Windows warns on unsigned programs | Needs a certificate (a decision for the owner) |
| 11 | No in-app first-run guide and no accessibility check | Onboarding and inclusion | 1.2 |

## Verdict

EPSS Desk is a credible, well-tested tool with two things competitors don't have together: **date replay** and a **decision log that flags changed evidence**. Its main weaknesses are the ones every honest competitor also has, plus the gaps above. For one analyst on Windows who wants a clear, explainable ranking from scanner output, it is ready. For a team or a public release, gaps 1, 2, 5 and 7 should be closed first.

## Sources

- CVE Prioritizer: https://pypi.org/project/cve-prioritizer/ and https://github.com/TURROKS/CVE_Prioritizer
- SploitScan: https://github.com/xaitax/SploitScan and https://pypi.org/project/sploitscan
- VulnParse-Pin: https://pypi.org/project/VulnParse-Pin/
- DefectDojo EPSS/KEV (Pro): https://docs.defectdojo.com/triage_findings/finding_scoring/epss_kev/
- Dependency-Track 5.1: https://dependencytrack.org/news/dependency-track-5-1
- EPSS MCP (jgamblin): https://glama.ai/mcp/servers/jgamblin/EPSS-MCP
- Vulnerability intelligence MCP (firetix): https://github.com/firetix/vulnerability-intelligence-mcp-server
- EPSS client libraries: https://pypi.org/project/epss-py/ , https://pypi.org/project/epss-client , https://github.com/Hoplite-Consulting/EPSS-CLI
- whitfieldsdad/epss: https://github.com/whitfieldsdad/epss
- alilleybrinker/epss: https://github.com/alilleybrinker/epss
