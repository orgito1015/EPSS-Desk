# EPSS priority back-test

Run on 2026-12-25. Snapshots: 2026-11-25, 2026-10-26, 2026-09-26, 2026-08-27, 2026-07-28, 2026-06-28. Outcome: CVE added to CISA KEV within the horizon after the snapshot date (horizon 30 days).

## Result (all snapshots pooled)

- CVEs in the universe: 2,240,457; added to KEV within the horizon: 94; base rate 0.004%.

| EPSS threshold at snapshot | CVEs flagged | Flagged that were added to KEV | Precision | Recall | Lift over base rate |
| --- | --- | --- | --- | --- | --- |
| ≥ 0.01 | 875,349 | 44 | 0.005% | 46.8% | 1.2× |
| ≥ 0.05 | 173,953 | 27 | 0.016% | 28.7% | 3.7× |
| ≥ 0.10 | 94,145 | 22 | 0.023% | 23.4% | 5.6× |
| ≥ 0.20 | 52,064 | 15 | 0.029% | 16.0% | 6.9× |
| ≥ 0.50 | 19,966 | 7 | 0.035% | 7.4% | 8.4× |

## Share of later KEV additions captured by the top of the ranking

A random ranking would capture about the same share as the top slice itself (1%, 5%, 10%).

- Top 1% by EPSS: 7.4% of KEV additions (random: 1%)
- Top 5% by EPSS: 26.6% of KEV additions (random: 5%)
- Top 10% by EPSS: 29.8% of KEV additions (random: 10%)

## Queue size at the EPSS 0.1 threshold (used by priorities 2 and 3)

- On average per snapshot: 15,691 CVEs at or above 0.1, of which 3.7 were added to KEV within 30 days.

## Per snapshot

| Snapshot | Universe | Added to KEV in horizon | Base rate |
| --- | --- | --- | --- |
| 2026-11-25 | 411,057 | 23 | 0.006% |
| 2026-10-26 | 393,734 | 17 | 0.004% |
| 2026-09-26 | 378,116 | 10 | 0.003% |
| 2026-08-27 | 363,748 | 16 | 0.004% |
| 2026-07-28 | 351,557 | 16 | 0.005% |
| 2026-06-28 | 342,245 | 12 | 0.004% |

## Method

- skipped no archive: []
- horizon days: 30
- outcome: CVE added to CISA KEV within the horizon after the snapshot date
- universe: CVEs with an EPSS score on the snapshot date and not already in KEV
- cvss used: False

## Limits

- Only EPSS is tested. CVSS history is not in the feeds, so the combined rules are not back-tested.
- KEV is the outcome. EPSS is not known to be independent of KEV listings (not verified).
- Circularity: EPSS is built partly from observed exploitation, and KEV listings follow observed exploitation. A high score before a listing may reflect the same evidence, not a prediction. This test cannot separate the two.
- Few months of data: results are indicative, not a statistical proof.
- Base rate is tiny (most CVEs are never added to KEV in a month), so precision values are small numbers. Lift is the useful comparison.

Reading the table: a lift above 1 means flagged CVEs were added to KEV more often than random CVEs. Precision and recall trade off as the threshold changes.
