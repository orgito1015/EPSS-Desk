"""Local SQLite cache: EPSS scores by date, KEV catalogue, CVE records, decision log, metadata.

The database runs in WAL mode so the window and the command line can read while one of them
writes. Writes that hit a lock are retried with a short back-off.
"""

from __future__ import annotations

import os
import sqlite3
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterable, Optional, TypeVar

from ..logsetup import get_logger

log = get_logger("cache")
T = TypeVar("T")

SCHEMA_VERSION = "2"
SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS epss (
    cve TEXT NOT NULL, date TEXT NOT NULL, epss REAL NOT NULL, percentile REAL NOT NULL,
    PRIMARY KEY (cve, date)
);
CREATE INDEX IF NOT EXISTS epss_date ON epss (date);
CREATE TABLE IF NOT EXISTS kev (
    cve TEXT PRIMARY KEY, date_added TEXT, due_date TEXT, ransomware TEXT,
    vendor TEXT, product TEXT, name TEXT
);
CREATE TABLE IF NOT EXISTS cve_record (
    cve TEXT PRIMARY KEY, fetched_at TEXT NOT NULL, published TEXT, description TEXT,
    description_source TEXT, cvss REAL, cvss_version TEXT, cvss_vector TEXT, cvss_source TEXT,
    status TEXT NOT NULL DEFAULT 'ok'
);
CREATE TABLE IF NOT EXISTS decisions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cve TEXT NOT NULL, status TEXT NOT NULL, note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL, until TEXT,
    snap_priority INTEGER, snap_epss REAL, snap_kev INTEGER, snap_cvss REAL
);
CREATE INDEX IF NOT EXISTS decisions_cve ON decisions (cve);
CREATE TABLE IF NOT EXISTS exploits (
    cve TEXT NOT NULL, edb_id TEXT NOT NULL, date_published TEXT, verified INTEGER,
    description TEXT, PRIMARY KEY (cve, edb_id)
);
CREATE INDEX IF NOT EXISTS exploits_cve ON exploits (cve);
"""

WRITE_ATTEMPTS = 5


def default_data_dir() -> Path:
    override = os.environ.get("EPSS_DESK_HOME")
    if override:
        return Path(override)
    if sys.platform.startswith("win"):
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / "EPSSDesk"
    return Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share") / "epss_desk"


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _is_lock_error(exc: sqlite3.OperationalError) -> bool:
    text = str(exc).lower()
    return "locked" in text or "busy" in text


def with_retry(fn: Callable[[], T], attempts: int = WRITE_ATTEMPTS, sleep: Callable[[float], None] = time.sleep) -> T:
    """Run fn, retrying with back-off while the database is locked by another process."""
    for attempt in range(attempts):
        try:
            return fn()
        except sqlite3.OperationalError as exc:
            if not _is_lock_error(exc) or attempt == attempts - 1:
                raise
            delay = 0.05 * (2 ** attempt)
            log.warning("database busy, retrying in %.2fs (attempt %d of %d)", delay, attempt + 1, attempts)
            sleep(delay)
    raise RuntimeError("unreachable")  # pragma: no cover


class Cache:
    def __init__(self, path: Optional[Path | str] = None):
        """path: a database file, a folder (cache.sqlite is created inside it), or None for the default folder."""
        if path is None:
            self.path = default_data_dir() / "cache.sqlite"
        elif str(path) == ":memory:":
            self.path = Path(path)
        else:
            p = Path(path)
            self.path = p / "cache.sqlite" if (p.is_dir() or p.suffix == "") else p
        in_memory = str(self.path) == ":memory:"
        if not in_memory:
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(str(self.path), timeout=10)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA busy_timeout = 5000")
        if not in_memory:
            self.db.execute("PRAGMA journal_mode = WAL")
            self.db.execute("PRAGMA synchronous = NORMAL")
        with_retry(lambda: self.db.executescript(SCHEMA))
        self.set_meta("schema_version", SCHEMA_VERSION)

    def close(self) -> None:
        self.db.close()

    def _write(self, fn: Callable[[], T]) -> T:
        """Run a write-and-commit step, retrying if the database is locked."""
        def attempt() -> T:
            try:
                result = fn()
                self.db.commit()
                return result
            except Exception:
                self.db.rollback()
                raise
        return with_retry(attempt)

    # metadata -------------------------------------------------------------
    def get_meta(self, key: str) -> Optional[str]:
        row = self.db.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return row["value"] if row else None

    def set_meta(self, key: str, value: str) -> None:
        self._write(lambda: self.db.execute("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", (key, value)))

    # EPSS -----------------------------------------------------------------
    def store_epss(self, rows: Iterable[tuple[str, str, float, float]]) -> int:
        """rows of (cve, date, epss, percentile)."""
        rows = list(rows)
        cur = self._write(lambda: self.db.executemany(
            "INSERT OR REPLACE INTO epss (cve, date, epss, percentile) VALUES (?, ?, ?, ?)", rows))
        return cur.rowcount

    def epss_on(self, cve: str, date: str) -> Optional[tuple[float, float, str]]:
        row = self.db.execute(
            "SELECT epss, percentile, date FROM epss WHERE cve=? AND date=?", (cve, date)
        ).fetchone()
        return (row["epss"], row["percentile"], row["date"]) if row else None

    def epss_latest(self, cve: str) -> Optional[tuple[float, float, str]]:
        row = self.db.execute(
            "SELECT epss, percentile, date FROM epss WHERE cve=? ORDER BY date DESC LIMIT 1", (cve,)
        ).fetchone()
        return (row["epss"], row["percentile"], row["date"]) if row else None

    def epss_series(self, cve: str, since: Optional[str] = None) -> list[tuple[str, float, float]]:
        if since:
            rows = self.db.execute(
                "SELECT date, epss, percentile FROM epss WHERE cve=? AND date>=? ORDER BY date",
                (cve, since),
            )
        else:
            rows = self.db.execute("SELECT date, epss, percentile FROM epss WHERE cve=? ORDER BY date", (cve,))
        return [(r["date"], r["epss"], r["percentile"]) for r in rows]

    def epss_histogram(self, date: str, buckets: int = 50) -> list[int]:
        counts = [0] * buckets
        for row in self.db.execute(
            "SELECT MIN(CAST(epss * ? AS INTEGER), ?) AS b, COUNT(*) AS n FROM epss WHERE date=? GROUP BY b",
            (buckets, buckets - 1, date),
        ):
            counts[int(row["b"])] = row["n"]
        return counts

    def epss_population(self, date: str) -> list[float]:
        return [r["epss"] for r in self.db.execute("SELECT epss FROM epss WHERE date=? ORDER BY epss", (date,))]

    def epss_count(self, date: str) -> int:
        return self.db.execute("SELECT COUNT(*) FROM epss WHERE date=?", (date,)).fetchone()[0]

    # KEV ------------------------------------------------------------------
    def replace_kev(self, entries: Iterable[dict]) -> int:
        rows = [
            (e["cve"], e.get("date_added"), e.get("due_date"), e.get("ransomware"),
             e.get("vendor"), e.get("product"), e.get("name"))
            for e in entries
        ]

        def replace() -> None:
            self.db.execute("DELETE FROM kev")
            self.db.executemany("INSERT INTO kev VALUES (?, ?, ?, ?, ?, ?, ?)", rows)

        self._write(replace)
        return len(rows)

    def kev_entry(self, cve: str) -> Optional[sqlite3.Row]:
        return self.db.execute("SELECT * FROM kev WHERE cve=?", (cve,)).fetchone()

    def kev_recent(self, since: str) -> list[sqlite3.Row]:
        return list(self.db.execute("SELECT * FROM kev WHERE date_added>=? ORDER BY date_added DESC", (since,)))

    def kev_count(self) -> int:
        return self.db.execute("SELECT COUNT(*) FROM kev").fetchone()[0]

    # CVE records ----------------------------------------------------------
    def store_record(self, data: dict) -> None:
        cols = ["cve", "fetched_at", "published", "description", "description_source", "cvss",
                "cvss_version", "cvss_vector", "cvss_source", "status"]
        data.setdefault("fetched_at", utc_now())
        values = [data.get(c) for c in cols]
        self._write(lambda: self.db.execute(
            f"INSERT OR REPLACE INTO cve_record ({', '.join(cols)}) VALUES ({', '.join('?' * len(cols))})",
            values))

    def record(self, cve: str) -> Optional[sqlite3.Row]:
        return self.db.execute("SELECT * FROM cve_record WHERE cve=?", (cve,)).fetchone()

    @staticmethod
    def is_fresh(fetched_at: str, max_age_days: int = 7) -> bool:
        try:
            then = datetime.fromisoformat(fetched_at)
        except ValueError:
            return False
        return (datetime.now(timezone.utc) - then).days < max_age_days

    # public exploits -----------------------------------------------------
    def replace_exploits(self, rows: Iterable[tuple[str, str, str, int, str]]) -> int:
        """rows of (cve, edb_id, date_published, verified, description). Replaces the whole index."""
        rows = list(rows)

        def replace() -> None:
            self.db.execute("DELETE FROM exploits")
            self.db.executemany("INSERT OR REPLACE INTO exploits VALUES (?, ?, ?, ?, ?)", rows)

        self._write(replace)
        return len(rows)

    def exploits_for(self, cve: str) -> list[sqlite3.Row]:
        return list(self.db.execute("SELECT * FROM exploits WHERE cve=? ORDER BY edb_id", (cve,)))

    # decisions ------------------------------------------------------------
    def add_decision(self, row: dict) -> int:
        return self._write(lambda: self.db.execute(
            "INSERT INTO decisions (cve, status, note, created_at, until, snap_priority, snap_epss, snap_kev, snap_cvss)"
            " VALUES (:cve, :status, :note, :created_at, :until, :snap_priority, :snap_epss, :snap_kev, :snap_cvss)",
            row,
        ).lastrowid)

    def decisions(self) -> list[sqlite3.Row]:
        """Latest decision per CVE, newest first."""
        return list(self.db.execute(
            "SELECT d.* FROM decisions d JOIN (SELECT cve, MAX(id) AS mid FROM decisions GROUP BY cve) m"
            " ON d.id = m.mid ORDER BY d.created_at DESC"
        ))

    def decision_history(self, cve: str) -> list[sqlite3.Row]:
        return list(self.db.execute("SELECT * FROM decisions WHERE cve=? ORDER BY id DESC", (cve,)))


def to_json(obj) -> str:
    import json
    return json.dumps(obj, indent=2, ensure_ascii=False, default=str)
