"""The engine: enrichment, replay by date, change explanations, distribution and decisions.

The window, the command line and the MCP server all call this class, so they give the same answers.

Long operations report progress as (message, fraction) and can be cancelled with cancel().
"""

from __future__ import annotations

import bisect
import copy
import threading
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Callable, Iterable, Optional

from pathlib import Path

from ..logsetup import get_logger
from .cache import Cache, default_data_dir, utc_now
from .assets import ASSETS_FILE, Asset, AssetError, load_assets, match_assets
from .config import DEFAULTS, load_settings
from .models import CveRecord, normalize_cve
from .priority import Thresholds, assign
from .sources import (
    EPSS_BULK,
    EXPLOITDB_URL,
    KEV_URL,
    parse_exploitdb,
    Http,
    RateLimiter,
    SourceError,
    SourceNotFound,
    UrllibHttp,
    fetch_cve_org,
    fetch_epss,
    fetch_epss_archive,
    fetch_epss_series,
    fetch_nvd,
    nvd_api_key_from_env,
    parse_epss_bulk,
    parse_kev,
)

log = get_logger("engine")

DECISION_STATUSES = ("accept", "postpone", "fix")
Progress = Optional[Callable[[str, Optional[float]], None]]


class Cancelled(Exception):
    """The user cancelled a long operation. Work done so far stays in the cache."""


def _today():
    """Today's date (UTC) as a date object."""
    return datetime.now(timezone.utc).date()


def _valid_date(value: str) -> str:
    try:
        return datetime.strptime(value, "%Y-%m-%d").date().isoformat()
    except (TypeError, ValueError) as exc:
        raise ValueError(f"date must be YYYY-MM-DD, got {value!r}") from exc


def _fresh_hours(stamp: Optional[str], hours: float) -> bool:
    if not stamp:
        return False
    try:
        then = datetime.fromisoformat(stamp)
    except ValueError:
        return False
    return datetime.now(timezone.utc) - then < timedelta(hours=hours)


def open_engine(data_dir=None, cancel_event: Optional[threading.Event] = None,
                http: Optional[Http] = None) -> Engine:
    """The one way the window, the command line and the tests open an engine.
    Reads config.json from the data folder and creates the cache there if needed."""
    folder = Path(data_dir) if data_dir else default_data_dir()
    settings = load_settings(folder)
    engine = Engine(Cache(folder), http=http, settings=settings, cancel_event=cancel_event)
    default_assets = folder / ASSETS_FILE
    if default_assets.exists():
        try:
            engine.use_assets(default_assets)
        except AssetError as exc:
            engine.asset_warnings.append(f"{ASSETS_FILE} not applied: {exc}")
    return engine


def sort_key(rec: CveRecord) -> tuple:
    """Priority first, then the highest EPSS and CVSS. Unknown values sort after known ones."""
    return (rec.priority,
            -(rec.epss if rec.epss is not None else -1.0),
            -(rec.cvss if rec.cvss is not None else -1.0),
            rec.cve)


@dataclass
class Change:
    cve: str
    before: Optional[int]
    after: Optional[int]
    direction: str  # up, down, same, new, removed
    reasons: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"cve": self.cve, "before": self.before, "after": self.after,
                "direction": self.direction, "reasons": self.reasons}


@dataclass
class Result:
    records: list[CveRecord]
    warnings: list[str]


class Engine:
    def __init__(
        self,
        cache: Cache,
        http: Optional[Http] = None,
        nvd_api_key: Optional[str] = None,
        settings: Optional[dict] = None,
        cancel_event: Optional[threading.Event] = None,
    ):
        """After a cancel, use a new Engine: a cancelled engine stays cancelled."""
        self.cache = cache
        self.settings = copy.deepcopy(settings) if settings else copy.deepcopy(DEFAULTS)
        t = self.settings["thresholds"]
        self.thresholds = Thresholds(epss=t["epss"], cvss=t["cvss"])
        self.flags = self.settings["decision_flags"]
        nvd = self.settings["nvd"]
        self.http = http or UrllibHttp(timeout=nvd["timeout_seconds"])
        self.nvd_api_key = nvd_api_key if nvd_api_key is not None else nvd_api_key_from_env()
        self._cancel = cancel_event or threading.Event()
        interval = nvd["interval_with_key_seconds"] if self.nvd_api_key else nvd["interval_without_key_seconds"]
        # NVD allows 50 requests per 30 s with a key, 5 without. Waiting ends early on cancel.
        self.nvd_limiter = RateLimiter(interval, wake=self._cancel)
        self.warnings: list[str] = []
        self.assets: dict[str, Asset] = {}
        self.asset_warnings: list[str] = []

    def use_assets(self, path: Path | str) -> int:
        """Load an asset list for the reason text. Returns how many assets were read.
        Raises AssetError if the file cannot be used; the previous list is kept then."""
        self.assets = load_assets(path)
        return len(self.assets)

    # --- cancellation and progress -------------------------------------------

    def cancel(self) -> None:
        self._cancel.set()

    def _check(self) -> None:
        if self._cancel.is_set():
            log.info("operation cancelled by the user")
            raise Cancelled("cancelled")

    @staticmethod
    def _say(progress: Progress, message: str, fraction: Optional[float] = None) -> None:
        if progress:
            progress(message, fraction)

    # --- feeds --------------------------------------------------------------

    def refresh_feeds(self, force: bool = False, progress: Progress = None) -> dict[str, str]:
        """Download the daily EPSS file and the KEV list when the cache is older than the configured age."""
        status = {}
        status["epss"] = self._refresh_epss_bulk(force, progress)
        self._check()
        status["kev"] = self._refresh_kev(force, progress)
        self._check()
        status["exploitdb"] = self._refresh_exploits(force, progress)
        return status

    def _refresh_exploits(self, force: bool, progress: Progress) -> str:
        if not force and _fresh_hours(self.cache.get_meta("exploitdb_fetched_at"), self._max_age()):
            return f"cached ({self.cache.get_meta('exploitdb_count') or 0} exploit links)"
        self._say(progress, "Downloading ExploitDB index (about 11 MB)", None)
        try:
            rows = parse_exploitdb(self.http.get(EXPLOITDB_URL))
        except SourceError as exc:
            log.warning("ExploitDB index unavailable: %s", exc)
            return f"unavailable: {exc}"
        count = self.cache.replace_exploits(rows)
        self.cache.set_meta("exploitdb_fetched_at", utc_now())
        self.cache.set_meta("exploitdb_count", str(count))
        log.info("ExploitDB index updated (%d CVE-exploit links)", count)
        return f"updated ({count} CVE-exploit links)"

    def _max_age(self) -> float:
        return self.settings["feeds"]["max_age_hours"]

    def _refresh_epss_bulk(self, force: bool, progress: Progress) -> str:
        if not force and _fresh_hours(self.cache.get_meta("epss_bulk_fetched_at"), self._max_age()):
            return f"cached ({self.cache.get_meta('epss_current_date')})"
        self._say(progress, "Downloading daily EPSS file (about 10 MB)", None)
        try:
            raw = self.http.get(EPSS_BULK)
            score_date, rows = parse_epss_bulk(raw)
        except SourceError as exc:
            log.warning("EPSS daily file unavailable: %s", exc)
            return f"unavailable: {exc}"
        self.cache.store_epss(rows)
        self.cache.set_meta("epss_current_date", score_date)
        self.cache.set_meta("epss_bulk_fetched_at", utc_now())
        log.info("EPSS daily file updated to %s (%d scores)", score_date, len(rows))
        return f"updated to {score_date} ({len(rows)} scores)"

    def _refresh_kev(self, force: bool, progress: Progress) -> str:
        if not force and _fresh_hours(self.cache.get_meta("kev_fetched_at"), self._max_age()):
            return f"cached ({self.cache.kev_count()} entries)"
        self._say(progress, "Downloading CISA KEV list", None)
        try:
            entries = parse_kev(self.http.get(KEV_URL))
        except SourceError as exc:
            log.warning("KEV list unavailable: %s", exc)
            return f"unavailable: {exc}"
        count = self.cache.replace_kev(entries)
        self.cache.set_meta("kev_fetched_at", utc_now())
        log.info("KEV list updated (%d entries)", count)
        return f"updated ({count} entries)"

    # --- enrichment ---------------------------------------------------------

    def enrich(
        self,
        cves: Iterable[str],
        seen_in: Optional[dict[str, list[str]]] = None,
        as_of: Optional[str] = None,
        offline: bool = False,
        refresh: bool = False,
        progress: Progress = None,
    ) -> Result:
        """Score each CVE. With as_of, EPSS and KEV are shown as they were on that date."""
        self.warnings = list(self.asset_warnings)
        seen_in = seen_in or {}
        unique: list[str] = []
        invalid: list[str] = []
        for raw in cves:
            cve = normalize_cve(raw)
            if cve is None:
                invalid.append(str(raw))
            elif cve not in unique:
                unique.append(cve)
        if invalid:
            self.warnings.append(f"{len(invalid)} value(s) are not CVE ids and were skipped")
        if as_of:
            as_of = _valid_date(as_of)
        log.info("enrich: %d CVE(s), as_of=%s, offline=%s, refresh=%s", len(unique), as_of, offline, refresh)

        if not offline:
            self._prepare(unique, as_of, refresh, progress)
        else:
            self.warnings.append("offline: using cached data only")

        if as_of:
            self.warnings.append(
                f"replayed to {as_of}: EPSS and KEV are as of that date; CVSS and descriptions are current"
            )

        records = []
        total = max(len(unique), 1)
        for i, cve in enumerate(unique, 1):
            self._check()
            if progress and i % 50 == 0:
                self._say(progress, f"Scoring {i}/{len(unique)}", i / total)
            records.append(self._build(cve, seen_in.get(cve, []), as_of))
        if as_of:
            no_score = sum(1 for r in records if r.epss is None)
            if no_score:
                self.warnings.append(
                    f"{no_score} CVE(s) have no EPSS score for {as_of} in the cache or the FIRST API or archive"
                )
        return Result(records=records, warnings=list(self.warnings))

    def _prepare(self, cves: list[str], as_of: Optional[str], refresh: bool, progress: Progress) -> None:
        if as_of is None:
            for line in self._refresh_status(refresh, progress):
                self.warnings.append(line)
            self._check()
            missing = [c for c in cves if self.cache.epss_latest(c) is None]
            self._fetch_epss(missing, None, progress)
        else:
            missing = [c for c in cves if self.cache.epss_on(c, as_of) is None]
            self._fetch_epss(missing, as_of, progress)
        self._check()
        self._fetch_records(cves, refresh, progress)

    def _refresh_status(self, refresh: bool, progress: Progress) -> list[str]:
        status = self.refresh_feeds(force=refresh, progress=progress)
        return [f"EPSS daily file: {status['epss']}", f"KEV list: {status['kev']}"]

    def _fetch_epss(self, cves: list[str], as_of: Optional[str], progress: Progress) -> None:
        if not cves:
            return
        self._say(progress, f"Fetching EPSS for {len(cves)} CVE(s)", None)
        try:
            rows = fetch_epss(self.http, cves, as_of)
        except SourceError as exc:
            log.warning("EPSS API unavailable: %s", exc)
            self.warnings.append(f"EPSS API unavailable: {exc}")
            return
        self.cache.store_epss(rows)
        if as_of and any(self.cache.epss_on(c, as_of) is None for c in cves):
            self._fetch_archive(as_of, progress)

    def _fetch_archive(self, as_of: str, progress: Progress) -> None:
        """The API has no history before some dates. The daily archive file fills the gap, once per date."""
        marker = f"epss_archive:{as_of}"
        if self.cache.get_meta(marker):
            return
        self._say(progress, f"Downloading EPSS archive for {as_of}", None)
        try:
            _, rows = fetch_epss_archive(self.http, as_of)
        except SourceNotFound:
            self.cache.set_meta(marker, "not-published")
            log.info("no EPSS archive for %s", as_of)
            return
        except SourceError as exc:
            log.warning("EPSS archive for %s unavailable: %s", as_of, exc)
            self.warnings.append(f"EPSS archive for {as_of} unavailable: {exc}")
            return
        self.cache.store_epss(rows)
        self.cache.set_meta(marker, f"{len(rows)} scores")

    def _fetch_records(self, cves: list[str], refresh: bool, progress: Progress) -> None:
        todo = []
        for cve in cves:
            row = self.cache.record(cve)
            if refresh or row is None or not Cache.is_fresh(row["fetched_at"], self.settings["records"]["max_age_days"]):
                todo.append(cve)
        if todo:
            self._say(progress, f"Fetching CVSS and descriptions for {len(todo)} CVE(s)", 0.0)
        for n, cve in enumerate(todo, 1):
            self._check()
            if progress and n % 10 == 0:
                self._say(progress, f"CVSS and descriptions: {n}/{len(todo)}", n / len(todo))
            self._fetch_one_record(cve)

    def _fetch_one_record(self, cve: str) -> None:
        """NVD first. If NVD has no CVSS score, use the score the issuing CNA published on CVE.org."""
        self._check()
        nvd = None
        try:
            nvd = fetch_nvd(self.http, cve, self.nvd_api_key, self.nvd_limiter)
        except SourceError as exc:
            log.warning("NVD unavailable for %s: %s", cve, exc)
            self.warnings.append(f"NVD unavailable for {cve}: {exc}")
        self._check()
        cna = None
        if nvd is None or nvd.get("cvss") is None:
            try:
                cna = fetch_cve_org(self.http, cve)
            except SourceError as exc:
                log.warning("CVE.org unavailable for %s: %s", cve, exc)
                self.warnings.append(f"CVE.org unavailable for {cve}: {exc}")
        if nvd is None and cna is None:
            return  # nothing known; try again next time instead of caching a failure
        rec = dict(nvd or cna)
        if nvd is not None and nvd.get("cvss") is None and cna and cna.get("cvss") is not None:
            for key in ("cvss", "cvss_version", "cvss_vector", "cvss_source"):
                rec[key] = cna.get(key)
            if not rec.get("description"):
                rec["description"] = cna.get("description")
                rec["description_source"] = cna.get("description_source")
        if rec.get("cvss") is None and rec.get("status") == "ok":
            rec["status"] = "no-score"
        rec["cve"] = cve
        self.cache.store_record(rec)

    def _build(self, cve: str, where: list[str], as_of: Optional[str]) -> CveRecord:
        rec = CveRecord(cve=cve, seen_in=list(where), as_of=as_of)

        score = self.cache.epss_on(cve, as_of) if as_of else self.cache.epss_latest(cve)
        if score:
            rec.epss, rec.percentile, rec.epss_date = score
        if as_of and score is None:
            rec.warnings.append(f"no EPSS score for {as_of}")

        kev = self.cache.kev_entry(cve)
        if kev is not None:
            rec.kev_date_added = kev["date_added"]
            if as_of is None or (kev["date_added"] or "") <= as_of:
                rec.kev = True
                rec.kev_due_date = kev["due_date"]
                rec.kev_ransomware = kev["ransomware"]
            else:
                rec.kev_date_added = None
                rec.warnings.append(f"added to KEV later, on {kev['date_added']}")

        row = self.cache.record(cve)
        if row is not None:
            rec.description = row["description"]
            rec.published = row["published"]
            rec.cvss = row["cvss"]
            rec.cvss_version = row["cvss_version"]
            rec.cvss_vector = row["cvss_vector"]
            rec.cvss_source = row["cvss_source"]
        if rec.cvss is None:
            rec.warnings.append("no CVSS score from NVD or the CVE record")
        assign(rec, self.thresholds)
        exploits = self.cache.exploits_for(cve)
        rec.exploit_count = len(exploits)
        rec.exploit_ids = [e["edb_id"] for e in exploits]
        if exploits:
            # Shown for the analyst; deliberately not part of the priority rules until it is validated.
            rec.reason += f"; public exploits: {len(exploits)} (EDB {', '.join(rec.exploit_ids[:3])})"
        # Asset notes explain the finding; like the exploit count, they never change the priority.
        matched = match_assets(rec.seen_in, self.assets)
        if matched:
            rec.assets = [a.name for a in matched]
            rec.reason += "; " + "; ".join(a.describe() for a in matched)
        return rec

    # --- history and distribution -------------------------------------------

    def validate(self, snapshots: int = 6, horizon_days: int = 30, progress: Progress = None) -> dict:
        """Back-test the EPSS part of the priority rules against later KEV additions. See core/validate.py."""
        from .validate import backtest

        def step(message: str, fraction: Optional[float] = None) -> None:
            self._check()  # lets Cancel stop between snapshots
            self._say(progress, message, fraction)

        return backtest(self, snapshots=snapshots, horizon_days=horizon_days, progress=step)

    def history(self, cve: str, days: int = 30, offline: bool = False) -> list[tuple[str, float, float]]:
        cve = normalize_cve(cve) or cve
        if not offline:
            try:
                self.cache.store_epss(fetch_epss_series(self.http, cve, days))
            except SourceError as exc:
                log.warning("history unavailable for %s: %s", cve, exc)
                self.warnings.append(f"history unavailable: {exc}")
        since = (_today() - timedelta(days=days)).isoformat()
        return self.cache.epss_series(cve, since=since)

    def distribution(self, cve: Optional[str] = None, buckets: int = 50) -> dict:
        """EPSS score distribution for the current daily file, with optional marker for one CVE."""
        day = self.cache.get_meta("epss_current_date")
        if not day:
            return {"available": False, "reason": "no EPSS daily file in the cache; run update"}
        population = self.cache.epss_population(day)
        result = {
            "available": True,
            "date": day,
            "total": len(population),
            "buckets": buckets,
            "counts": self.cache.epss_histogram(day, buckets),
        }
        if cve:
            latest = self.cache.epss_latest(normalize_cve(cve) or cve)
            if latest:
                score = latest[0]
                below = bisect.bisect_left(population, score)
                result["marker"] = {"cve": normalize_cve(cve) or cve, "epss": score,
                                    "percentile_in_file": round(below / max(len(population), 1), 4)}
        return result

    # --- changes ------------------------------------------------------------

    @staticmethod
    def explain_changes(before: list[CveRecord], after: list[CveRecord]) -> list[Change]:
        """What moved between two sets of records, and why. Used for date replays and scan comparisons."""
        old = {r.cve: r for r in before}
        new = {r.cve: r for r in after}
        changes: list[Change] = []
        for cve in sorted(set(old) | set(new)):
            a, b = old.get(cve), new.get(cve)
            if a is None:
                changes.append(Change(cve, None, b.priority, "new", ["appears only in the later set"]))
                continue
            if b is None:
                changes.append(Change(cve, a.priority, None, "removed", ["no longer in the later set"]))
                continue
            reasons = []
            if a.kev != b.kev:
                reasons.append("added to KEV" if b.kev else "removed from KEV")
            if a.epss is None and b.epss is not None:
                reasons.append(f"EPSS became known: {b.epss:.3f}")
            elif a.epss is not None and b.epss is None:
                reasons.append(f"EPSS became unknown (was {a.epss:.3f})")
            elif a.epss is not None and b.epss is not None and abs(a.epss - b.epss) >= 0.001:
                verb = "rose" if b.epss > a.epss else "fell"
                reasons.append(f"EPSS {verb} from {a.epss:.3f} to {b.epss:.3f}")
            if a.cvss is not None and b.cvss is not None and abs(a.cvss - b.cvss) >= 0.05:
                reasons.append(f"CVSS changed from {a.cvss:.1f} to {b.cvss:.1f}")
            if b.priority < a.priority:
                direction = "up"
            elif b.priority > a.priority:
                direction = "down"
            else:
                direction = "same"
            if direction != "same" or reasons:
                changes.append(Change(cve, a.priority, b.priority, direction, reasons))
        order = {"up": 0, "new": 1, "down": 2, "removed": 3, "same": 4}
        changes.sort(key=lambda c: (order[c.direction], c.after or 9, c.cve))
        return changes

    def replay_changes(self, cves: list[str], date_from: str, date_to: str,
                       seen_in: Optional[dict] = None, offline: bool = False) -> tuple[list[Change], list[str]]:
        a = self.enrich(cves, seen_in, as_of=date_from, offline=offline)
        b = self.enrich(cves, seen_in, as_of=date_to, offline=offline)
        return self.explain_changes(a.records, b.records), list(dict.fromkeys(a.warnings + b.warnings))

    # --- decision log -------------------------------------------------------

    def decide(self, cve: str, status: str, note: str = "", until: Optional[str] = None,
               offline: bool = False) -> dict:
        cve_id = normalize_cve(cve)
        if cve_id is None:
            raise ValueError(f"not a CVE id: {cve!r}")
        if status not in DECISION_STATUSES:
            raise ValueError(f"status must be one of {', '.join(DECISION_STATUSES)}")
        if until:
            until = _valid_date(until)
        rec = self.enrich([cve_id], offline=offline).records[0]
        row = {
            "cve": cve_id, "status": status, "note": note or "", "created_at": utc_now(),
            "until": until, "snap_priority": rec.priority, "snap_epss": rec.epss,
            "snap_kev": int(rec.kev), "snap_cvss": rec.cvss,
        }
        self.cache.add_decision(row)
        log.info("decision recorded: %s %s", status, cve_id)
        return row

    def review_decisions(self, offline: bool = False) -> list[dict]:
        """Latest decision per CVE, with the evidence that has changed since it was made."""
        rows = self.cache.decisions()
        if not rows:
            return []
        current = {r.cve: r for r in self.enrich([r["cve"] for r in rows], offline=offline).records}
        today = _today().isoformat()
        epss_delta_limit = self.flags["epss_delta"]
        cvss_delta_limit = self.flags["cvss_delta"]
        out = []
        for row in rows:
            rec = current[row["cve"]]
            flags: list[str] = []
            if row["status"] in ("accept", "postpone"):
                if rec.priority < row["snap_priority"]:
                    flags.append(f"priority rose from {row['snap_priority']} to {rec.priority}")
                if rec.kev and not row["snap_kev"]:
                    flags.append("added to KEV since the decision")
                if row["snap_epss"] is not None and rec.epss is not None:
                    delta = rec.epss - row["snap_epss"]
                    if abs(delta) >= epss_delta_limit:
                        verb = "rose" if delta > 0 else "fell"
                        flags.append(f"EPSS {verb} from {row['snap_epss']:.3f} to {rec.epss:.3f}")
                if row["snap_cvss"] is not None and rec.cvss is not None and abs(rec.cvss - row["snap_cvss"]) >= cvss_delta_limit:
                    flags.append(f"CVSS changed from {row['snap_cvss']:.1f} to {rec.cvss:.1f}")
                if row["status"] == "postpone" and row["until"] and row["until"] < today:
                    flags.append(f"postponed until {row['until']}, which has passed")
            out.append({
                "cve": row["cve"], "status": row["status"], "note": row["note"],
                "decided_at": row["created_at"], "until": row["until"],
                "priority_then": row["snap_priority"], "priority_now": rec.priority,
                "epss_then": row["snap_epss"], "epss_now": rec.epss,
                "kev_now": rec.kev, "flagged": bool(flags), "flags": flags,
            })
        return out
