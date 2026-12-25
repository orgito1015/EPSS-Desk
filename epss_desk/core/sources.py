"""Data sources: FIRST (EPSS), CISA (KEV), NVD and the CVE.org record (CVSS fallback).

Only these hosts are contacted, and only to download public vulnerability data.
Nothing about the user or their systems is sent.
"""

from __future__ import annotations

import csv
import gzip
import io
import json
import os
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Callable, Iterable, Optional, Protocol

from ..core.models import normalize_cve

USER_AGENT = "EPSSDesk/1.0 (vulnerability prioritisation; local client)"
EPSS_API = "https://api.first.org/data/v1/epss"
EPSS_BULK = "https://epss.cyentia.com/epss_scores-current.csv.gz"
EPSS_ARCHIVE = "https://epss.cyentia.com/epss_scores-{date}.csv.gz"  # daily archive, used when the API has no date
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CVE_ORG_API = "https://cveawg.mitre.org/api/cve/{cve}"
MAX_DOWNLOAD_BYTES = 200 * 1024 * 1024
MAX_DECOMPRESSED_BYTES = 500 * 1024 * 1024
EPSS_BATCH = 100


class SourceError(RuntimeError):
    """A data source could not be reached or returned something unusable."""


class Http(Protocol):
    def get(self, url: str, params: Optional[dict] = None, headers: Optional[dict] = None) -> bytes: ...


class UrllibHttp:
    def __init__(self, timeout: float = 30.0):
        self.timeout = timeout

    def get(self, url: str, params: Optional[dict] = None, headers: Optional[dict] = None) -> bytes:
        if params:
            url = url + "?" + urllib.parse.urlencode(params, safe=",")
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, **(headers or {})})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                data = resp.read(MAX_DOWNLOAD_BYTES + 1)
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                raise SourceNotFound(url) from exc
            raise SourceError(f"HTTP {exc.code} from {urllib.parse.urlsplit(url).netloc}") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise SourceError(f"cannot reach {urllib.parse.urlsplit(url).netloc}: {exc}") from exc
        if len(data) > MAX_DOWNLOAD_BYTES:
            raise SourceError("download larger than the size limit")
        return data


class SourceNotFound(SourceError):
    """The source answered, but has no entry for this request (for example a CVE.org 404)."""


class RateLimiter:
    """Spaces out requests. If an Event is given, waiting ends early when it is set (cancel)."""

    def __init__(self, min_interval: float, wake: Optional[threading.Event] = None):
        self.min_interval = min_interval
        self._last = 0.0
        self._wake = wake

    def wait(self) -> None:
        delay = self._last + self.min_interval - time.monotonic()
        if delay > 0:
            if self._wake is not None:
                self._wake.wait(delay)
            else:
                time.sleep(delay)
        self._last = time.monotonic()


def chunks(items: list, size: int) -> Iterable[list]:
    for i in range(0, len(items), size):
        yield items[i:i + size]


# --- EPSS ---------------------------------------------------------------------

def fetch_epss(http: Http, cves: list[str], date: Optional[str] = None) -> list[tuple[str, str, float, float]]:
    """Scores from the FIRST API. Returns (cve, date, epss, percentile). Unknown CVEs are omitted."""
    out: list[tuple[str, str, float, float]] = []
    for batch in chunks(cves, EPSS_BATCH):
        params: dict = {"cve": ",".join(batch)}
        if date:
            params["date"] = date
        payload = _json(http.get(EPSS_API, params))
        for row in payload.get("data", []):
            try:
                out.append((row["cve"].upper(), row["date"], float(row["epss"]), float(row["percentile"])))
            except (KeyError, TypeError, ValueError):
                continue
    return out


def fetch_epss_series(http: Http, cve: str, days: int = 30) -> list[tuple[str, str, float, float]]:
    payload = _json(http.get(EPSS_API, {"cve": cve, "scope": "time-series", "days": str(days)}))
    out = []
    for row in payload.get("data", []):
        try:
            out.append((row["cve"].upper(), row["date"], float(row["epss"]), float(row["percentile"])))
        except (KeyError, TypeError, ValueError):
            continue
    return out


def fetch_epss_archive(http: Http, date: str) -> tuple[str, list[tuple[str, str, float, float]]]:
    """All scores for one past day, from the daily archive. Raises SourceNotFound if there is no file."""
    return parse_epss_bulk(http.get(EPSS_ARCHIVE.format(date=date)))


EXPLOITDB_URL = "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv"


def parse_exploitdb(raw: bytes) -> list[tuple[str, str, str, int, str]]:
    """Public exploits from the ExploitDB index: (cve, edb_id, date_published, verified, description).
    One exploit can list several CVEs in its 'codes' column, separated by ';'."""
    try:
        text = raw.decode("utf-8-sig", errors="replace")
    except AttributeError as exc:  # pragma: no cover
        raise SourceError("ExploitDB index is not bytes") from exc
    rows = []
    for rec in csv.DictReader(io.StringIO(text)):
        edb_id = (rec.get("id") or "").strip()
        if not edb_id:
            continue
        for code in (rec.get("codes") or "").split(";"):
            cve = normalize_cve(code.strip())
            if cve:
                rows.append((cve, edb_id, rec.get("date_published") or "",
                             1 if (rec.get("verified") or "").strip() == "1" else 0,
                             (rec.get("description") or "")[:500]))
    if not rows:
        raise SourceError("ExploitDB index has no CVE-linked exploits")
    return rows


def parse_epss_bulk(raw: bytes) -> tuple[str, list[tuple[str, str, float, float]]]:
    """Parse the daily gzip CSV. Returns (score_date, rows)."""
    try:
        # Cap the decompressed size too: a small download can expand a lot (gzip bomb).
        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
            data = stream.read(MAX_DECOMPRESSED_BYTES + 1)
        if len(data) > MAX_DECOMPRESSED_BYTES:
            raise SourceError("EPSS daily file is larger than the size limit once decompressed")
        text = data.decode("utf-8")
    except (OSError, UnicodeDecodeError, EOFError) as exc:
        raise SourceError("EPSS daily file is not a valid gzip UTF-8 file") from exc
    score_date = ""
    lines = []
    for line in text.splitlines():
        if line.startswith("#"):
            for part in line.lstrip("#").split(","):
                if part.strip().startswith("score_date:"):
                    score_date = part.split(":", 1)[1].strip()[:10]
            continue
        lines.append(line)
    rows = []
    for rec in csv.DictReader(io.StringIO("\n".join(lines))):
        cve = normalize_cve(rec.get("cve", ""))
        try:
            rows.append((cve, score_date, float(rec["epss"]), float(rec["percentile"])))
        except (KeyError, TypeError, ValueError):
            continue
    rows = [r for r in rows if r[0]]
    if not score_date or not rows:
        raise SourceError("EPSS daily file has no score date or no rows")
    return score_date, rows


# --- KEV ----------------------------------------------------------------------

def parse_kev(raw: bytes) -> list[dict]:
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SourceError("KEV feed is not valid JSON") from exc
    out = []
    for item in payload.get("vulnerabilities", []):
        cve = normalize_cve(item.get("cveID", ""))
        if not cve:
            continue
        out.append({
            "cve": cve,
            "date_added": item.get("dateAdded"),
            "due_date": item.get("dueDate"),
            "ransomware": item.get("knownRansomwareCampaignUse"),
            "vendor": item.get("vendorProject"),
            "product": item.get("product"),
            "name": item.get("vulnerabilityName"),
        })
    if not out:
        raise SourceError("KEV feed contains no entries")
    return out


# --- NVD and CVE.org ----------------------------------------------------------

_NVD_METRIC_KEYS = ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2")


def _pick_metric(metrics: dict, keys: Iterable[str]) -> Optional[tuple[float, str, str, str]]:
    """Return (score, version, vector, assigner-type) from the first usable CVSS block."""
    for key in keys:
        entries = metrics.get(key) or []
        entries = sorted(entries, key=lambda e: e.get("type") != "Primary")
        for entry in entries:
            data = entry.get("cvssData") or {}
            score = data.get("baseScore")
            if isinstance(score, (int, float)):
                return float(score), data.get("version") or key[-3:], data.get("vectorString") or "", entry.get("type", "")
    return None


def parse_nvd(raw: bytes, cve: str) -> Optional[dict]:
    payload = _json(raw)
    items = payload.get("vulnerabilities") or []
    if not items:
        return None
    item = items[0].get("cve", {})
    descs = {d.get("lang"): d.get("value") for d in item.get("descriptions", [])}
    metric = _pick_metric(item.get("metrics", {}), _NVD_METRIC_KEYS)
    rec = {
        "cve": cve,
        "published": item.get("published"),
        "description": descs.get("en") or next(iter(descs.values()), None),
        "description_source": "NVD",
        "status": "ok",
        "cvss": None, "cvss_version": None, "cvss_vector": None, "cvss_source": None,
    }
    if metric:
        rec.update(cvss=metric[0], cvss_version=metric[1], cvss_vector=metric[2], cvss_source="NVD")
    return rec


def parse_cve_org(raw: bytes, cve: str) -> dict:
    """CVE record from CVE.org. The CNA (the issuing authority) is preferred over ADP enrichment."""
    payload = _json(raw)
    meta = payload.get("cveMetadata", {})
    containers = payload.get("containers", {})
    cna = containers.get("cna", {})
    assigner = meta.get("assignerShortName") or "CNA"
    descs = {d.get("lang"): d.get("value") for d in cna.get("descriptions", [])}
    rec = {
        "cve": cve,
        "published": meta.get("datePublished") or cna.get("datePublic"),
        "description": descs.get("en") or next(iter(descs.values()), None),
        "description_source": f"CNA:{assigner}",
        "status": "ok",
        "cvss": None, "cvss_version": None, "cvss_vector": None, "cvss_source": None,
    }
    metric_sets = [cna] + list(containers.get("adp", []))
    for block in metric_sets:
        metric = _pick_metric(_flatten_cve_org_metrics(block.get("metrics", [])), _NVD_METRIC_KEYS)
        if metric:
            name = assigner if block is cna else (block.get("providerMetadata", {}).get("shortName") or "ADP")
            rec.update(cvss=metric[0], cvss_version=metric[1], cvss_vector=metric[2],
                       cvss_source=f"CNA:{name}" if block is cna else f"ADP:{name}")
            break
    if rec["cvss"] is None:
        rec["status"] = "no-score"
    return rec


def _flatten_cve_org_metrics(metrics: list[dict]) -> dict:
    """CVE.org lists metrics as [{'cvssV3_1': {...}}, ...]; convert to the NVD shape."""
    out: dict = {}
    for entry in metrics:
        for key, value in entry.items():
            if key.startswith("cvssV3_1"):
                out.setdefault("cvssMetricV31", []).append({"type": "Primary", "cvssData": {**value, "version": "3.1"}})
            elif key.startswith("cvssV3_0"):
                out.setdefault("cvssMetricV30", []).append({"type": "Primary", "cvssData": {**value, "version": "3.0"}})
            elif key.startswith("cvssV4_0"):
                out.setdefault("cvssMetricV40", []).append({"type": "Primary", "cvssData": {**value, "version": "4.0"}})
            elif key.startswith("cvssV2_0"):
                out.setdefault("cvssMetricV2", []).append({"type": "Primary", "cvssData": {**value, "version": "2.0"}})
    return out


def fetch_nvd(http: Http, cve: str, api_key: Optional[str], limiter: RateLimiter) -> Optional[dict]:
    headers = {"apiKey": api_key} if api_key else None
    limiter.wait()
    try:
        raw = http.get(NVD_API, {"cveId": cve}, headers)
    except SourceNotFound:
        return None
    return parse_nvd(raw, cve)


def fetch_cve_org(http: Http, cve: str) -> Optional[dict]:
    try:
        raw = http.get(CVE_ORG_API.format(cve=cve))
    except SourceNotFound:
        return None
    return parse_cve_org(raw, cve)


def _json(raw: bytes | dict) -> dict:
    if isinstance(raw, dict):
        return raw
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SourceError("source returned invalid JSON") from exc
    if not isinstance(data, dict):
        raise SourceError("source returned an unexpected JSON shape")
    return data


def nvd_api_key_from_env() -> Optional[str]:
    return os.environ.get("NVD_API_KEY") or None
