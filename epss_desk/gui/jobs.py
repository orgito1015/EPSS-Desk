"""Background jobs for the window. No Qt here, so they can be tested directly.

Each job opens its own engine and cache connection (SQLite connections cannot be shared across
threads). Each takes the progress callback and the cancel event from the worker.
"""

from __future__ import annotations

import threading
from contextlib import contextmanager
from typing import Callable, Iterator, Optional

from ..core.engine import Engine, open_engine

Progress = Callable[[str, Optional[float]], None]


@contextmanager
def _engine(data_dir: Optional[str], cancel: threading.Event) -> Iterator[Engine]:
    eng = open_engine(data_dir, cancel_event=cancel)
    try:
        yield eng
    finally:
        eng.cache.close()


def job_update(data_dir, progress: Progress, cancel: threading.Event) -> dict:
    with _engine(data_dir, cancel) as eng:
        return eng.refresh_feeds(force=True, progress=progress)


def job_rank(data_dir, cves: list[str], seen: dict, as_of: Optional[str], offline: bool,
             refresh: bool, progress: Progress, cancel: threading.Event) -> dict:
    with _engine(data_dir, cancel) as eng:
        res = eng.enrich(cves, seen_in=seen, as_of=as_of, offline=offline, refresh=refresh, progress=progress)
        return {"records": res.records, "warnings": res.warnings}


def job_history(data_dir, cve: str, offline: bool, progress: Progress, cancel: threading.Event) -> dict:
    with _engine(data_dir, cancel) as eng:
        progress("Loading EPSS history", None)
        series = eng.history(cve, days=30, offline=offline)
        return {"series": series, "warnings": eng.warnings}


def job_distribution(data_dir, cve: Optional[str], progress: Progress, cancel: threading.Event) -> dict:
    with _engine(data_dir, cancel) as eng:
        progress("Building distribution", None)
        return eng.distribution(cve)


def job_decide(data_dir, cve: str, status: str, note: str, until: Optional[str], offline: bool,
               progress: Progress, cancel: threading.Event) -> dict:
    with _engine(data_dir, cancel) as eng:
        return eng.decide(cve, status, note=note, until=until, offline=offline)


def job_decisions(data_dir, offline: bool, progress: Progress, cancel: threading.Event) -> dict:
    with _engine(data_dir, cancel) as eng:
        progress("Checking decisions against current evidence", None)
        return {"items": eng.review_decisions(offline=offline), "warnings": eng.warnings}


def job_changes(data_dir, mode: str, cves: list[str], seen: dict, a: str, b: str,
                offline: bool, progress: Progress, cancel: threading.Event) -> dict:
    """mode 'dates': replay cves from date a to date b. mode 'scans': a and b are report paths."""
    from ..core.importers import collect

    with _engine(data_dir, cancel) as eng:
        if mode == "dates":
            changes, warnings = eng.replay_changes(cves, a, b, seen, offline)
            return {"changes": changes, "warnings": warnings}
        seen_a, w_a = collect([a])
        seen_b, w_b = collect([b])
        progress("Scoring first scan", None)
        before = eng.enrich(list(seen_a), seen_in=seen_a, offline=offline, progress=progress).records
        progress("Scoring second scan", None)
        after = eng.enrich(list(seen_b), seen_in=seen_b, offline=offline, progress=progress).records
        return {"changes": Engine.explain_changes(before, after), "warnings": w_a + w_b}


def job_validate(data_dir, progress: Progress, cancel: threading.Event) -> dict:
    with _engine(data_dir, cancel) as eng:
        return eng.validate(progress=progress)
