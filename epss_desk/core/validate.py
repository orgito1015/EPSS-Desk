"""Back-test: does a high EPSS score at one date predict a KEV listing in the following days?

Method (see the report it writes for the limits):
- Snapshot dates T are spaced 30 days apart, going back from today. Each snapshot uses the EPSS
  daily archive for T (the score as it was published that day).
- Universe at T: every CVE with an EPSS score at T that was NOT already in KEV at T.
- Positive: a CVE in the universe that was added to KEV in (T, T + horizon].
- For each EPSS threshold, a CVE is flagged if its score at T is at or above it. We report how
  many flagged CVEs became positives (precision), how many positives were flagged (recall), and
  lift = precision / base rate.
- Top-k capture: the share of positives inside the top 1%, 5% and 10% of the universe, sorted by EPSS.

CVSS is not used. Historical CVSS is not available in the feeds, so the test covers EPSS only.
"""

from __future__ import annotations

from datetime import date, timedelta
from typing import Callable, Optional

from ..logsetup import get_logger
from .sources import SourceError, SourceNotFound, fetch_epss_archive

log = get_logger("validate")
DEFAULT_THRESHOLDS = (0.01, 0.05, 0.1, 0.2, 0.5)
TOP_SHARES = (0.01, 0.05, 0.10)


def _snapshot_scores(engine, day: str) -> Optional[dict[str, float]]:
    """EPSS scores for one day. Uses the cache first, then the daily archive."""
    rows = engine.cache.db.execute("SELECT cve, epss FROM epss WHERE date=?", (day,)).fetchall()
    if not rows:
        marker = f"epss_archive:{day}"
        if engine.cache.get_meta(marker) == "not-published":
            return None
        try:
            _, archive_rows = fetch_epss_archive(engine.http, day)
        except SourceNotFound:
            engine.cache.set_meta(marker, "not-published")
            return None
        engine.cache.store_epss(archive_rows)
        engine.cache.set_meta(marker, f"{len(archive_rows)} scores")
        rows = engine.cache.db.execute("SELECT cve, epss FROM epss WHERE date=?", (day,)).fetchall()
    return {r["cve"]: r["epss"] for r in rows}


def backtest(engine, snapshots: int = 6, horizon_days: int = 30,
             thresholds: tuple[float, ...] = DEFAULT_THRESHOLDS,
             today: Optional[date] = None,
             progress: Optional[Callable[[str, Optional[float]], None]] = None) -> dict:
    today = today or date.today()
    kev_rows = engine.cache.db.execute("SELECT cve, date_added FROM kev WHERE date_added IS NOT NULL").fetchall()
    kev_dates = {r["cve"]: r["date_added"] for r in kev_rows}
    if not kev_dates:
        raise SourceError("no KEV data in the cache; run update first")

    results = []
    skipped = []
    for k in range(snapshots):
        t = today - timedelta(days=horizon_days + k * 30)
        day = t.isoformat()
        end = (t + timedelta(days=horizon_days)).isoformat()
        if progress:
            progress(f"Snapshot {day}", k / snapshots)
        scores = _snapshot_scores(engine, day)
        if scores is None:
            skipped.append(day)
            continue
        universe = {c: s for c, s in scores.items()
                    if not (c in kev_dates and kev_dates[c] <= day)}
        positives = {c for c in universe if c in kev_dates and day < kev_dates[c] <= end}
        results.append(_evaluate(day, end, universe, positives, thresholds))

    if not results:
        raise SourceError("no EPSS archive data for any snapshot date")
    pooled = _pool(results, thresholds)
    return {
        "method": {
            "snapshots": [r["date"] for r in results],
            "skipped_no_archive": skipped,
            "horizon_days": horizon_days,
            "outcome": "CVE added to CISA KEV within the horizon after the snapshot date",
            "universe": "CVEs with an EPSS score on the snapshot date and not already in KEV",
            "cvss_used": False,
        },
        "limits": [
            "Only EPSS is tested. CVSS history is not in the feeds, so the combined rules are not back-tested.",
            "KEV is the outcome. EPSS is not known to be independent of KEV listings (not verified).",
            "Circularity: EPSS is built partly from observed exploitation, and KEV listings follow observed "
            "exploitation. A high score before a listing may reflect the same evidence, not a prediction. "
            "This test cannot separate the two.",
            "Few months of data: results are indicative, not a statistical proof.",
            "Base rate is tiny (most CVEs are never added to KEV in a month), so precision values are small "
            "numbers. Lift is the useful comparison.",
        ],
        "snapshots": results,
        "pooled": pooled,
    }


def _evaluate(day: str, end: str, universe: dict[str, float], positives: set[str],
              thresholds: tuple[float, ...]) -> dict:
    n_universe = len(universe)
    n_pos = len(positives)
    base = n_pos / n_universe if n_universe else 0.0
    by_threshold = {}
    for t in thresholds:
        flagged = [c for c, s in universe.items() if s >= t]
        tp = sum(1 for c in flagged if c in positives)
        precision = tp / len(flagged) if flagged else None
        recall = tp / n_pos if n_pos else None
        lift = (precision / base) if (precision is not None and base > 0) else None
        by_threshold[str(t)] = {"flagged": len(flagged), "true_positives": tp,
                                "precision": precision, "recall": recall, "lift": lift}
    ranked = sorted(universe, key=lambda c: universe[c], reverse=True)
    top = {}
    for share in TOP_SHARES:
        k = max(1, int(len(ranked) * share)) if ranked else 0
        captured = sum(1 for c in ranked[:k] if c in positives)
        top[f"top_{int(share * 100)}pct_recall"] = (captured / n_pos) if n_pos else None
    return {"date": day, "horizon_end": end, "universe": n_universe, "positives": n_pos,
            "base_rate": base, "thresholds": by_threshold, "top_share": top}


def _pool(results: list[dict], thresholds: tuple[float, ...]) -> dict:
    universe = sum(r["universe"] for r in results)
    positives = sum(r["positives"] for r in results)
    base = positives / universe if universe else 0.0
    by_threshold = {}
    for t in thresholds:
        key = str(t)
        flagged = sum(r["thresholds"][key]["flagged"] for r in results)
        tp = sum(r["thresholds"][key]["true_positives"] for r in results)
        precision = tp / flagged if flagged else None
        recall = tp / positives if positives else None
        lift = (precision / base) if (precision is not None and base > 0) else None
        by_threshold[key] = {"flagged": flagged, "true_positives": tp,
                             "precision": precision, "recall": recall, "lift": lift}
    top = {}
    for share in TOP_SHARES:
        name = f"top_{int(share * 100)}pct_recall"
        vals = [(r["top_share"][name], r["positives"]) for r in results if r["top_share"][name] is not None]
        total = sum(p for _, p in vals)
        top[name] = (sum(v * p for v, p in vals) / total) if total else None
    return {"universe": universe, "positives": positives, "base_rate": base,
            "thresholds": by_threshold, "top_share": top}


def _pct(x: Optional[float]) -> str:
    if x is None:
        return "n/a"
    return f"{x * 100:.3f}%" if 0 < x < 0.001 else f"{x * 100:.1f}%"


def to_markdown(report: dict) -> str:
    p = report["pooled"]
    m = report["method"]
    lines = [
        "# EPSS priority back-test",
        "",
        f"Run on {date.today().isoformat()}. Snapshots: {', '.join(m['snapshots'])}. "
        f"Outcome: {m['outcome']} (horizon {m['horizon_days']} days).",
        "",
        "## Result (all snapshots pooled)",
        "",
        f"- CVEs in the universe: {p['universe']:,}; added to KEV within the horizon: {p['positives']:,}; "
        f"base rate {_pct(p['base_rate'])}.",
        "",
        "| EPSS threshold at snapshot | CVEs flagged | Flagged that were added to KEV | Precision | Recall | Lift over base rate |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for t, row in p["thresholds"].items():
        lines.append(f"| ≥ {float(t):.2f} | {row['flagged']:,} | {row['true_positives']:,} | "
                     f"{_pct(row['precision'])} | {_pct(row['recall'])} | "
                     f"{'n/a' if row['lift'] is None else f'{row[chr(108)+chr(105)+chr(102)+chr(116)]:.1f}×'} |")
    lines += ["", "## Share of later KEV additions captured by the top of the ranking", "",
              "A random ranking would capture about the same share as the top slice itself (1%, 5%, 10%).", ""]
    for name, value in p["top_share"].items():
        pct = name.split("_")[1].replace("pct", "")
        lines.append(f"- Top {pct}% by EPSS: {_pct(value)} of KEV additions (random: {pct}%)")
    per = p["thresholds"].get("0.1")
    if per:
        n = len(report["snapshots"]) or 1
        lines += ["", "## Queue size at the EPSS 0.1 threshold (used by priorities 2 and 3)", "",
                  f"- On average per snapshot: {per['flagged'] / n:,.0f} CVEs at or above 0.1, of which "
                  f"{per['true_positives'] / n:,.1f} were added to KEV within {m['horizon_days']} days."]
    lines += ["", "## Per snapshot", "", "| Snapshot | Universe | Added to KEV in horizon | Base rate |", "| --- | --- | --- | --- |"]
    for r in report["snapshots"]:
        lines.append(f"| {r['date']} | {r['universe']:,} | {r['positives']:,} | {_pct(r['base_rate'])} |")
    lines += ["", "## Method", ""]
    lines += [f"- {k.replace('_', ' ')}: {v}" for k, v in m.items() if k != "snapshots"]
    lines += ["", "## Limits", ""] + [f"- {x}" for x in report["limits"]]
    lines += ["", "Reading the table: a lift above 1 means flagged CVEs were added to KEV more often than "
              "random CVEs. Precision and recall trade off as the threshold changes."]
    return "\n".join(lines) + "\n"
