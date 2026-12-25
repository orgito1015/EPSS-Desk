"""Offline bundle: move the cached scores, KEV list, CVE records and public-exploit index to a
machine with no internet access.

A bundle is a zip file with two members:
- manifest.json: format version, app version, when it was made, row counts, and a SHA-256 of the data.
- data.sqlite: a copy of the feed tables only (epss, kev, cve_record, exploits, and the feed timestamps
  from meta).

Not included, on purpose: your decisions, your settings, your logs, and the reports you ranked.

Import checks the checksum and the table layout before it writes anything. It only keeps the newer
of two versions of a row (by fetch time), so importing an old bundle does not replace fresher data.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import tempfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from .. import __version__
from ..logsetup import get_logger

log = get_logger("bundle")
FORMAT = 1
MAX_DATA_BYTES = 2 * 1024 * 1024 * 1024
FEED_META_KEYS = ("epss_fetched_at", "kev_fetched_at", "exploitdb_fetched_at", "exploitdb_count")
REQUIRED_TABLES = {"epss", "kev", "cve_record", "exploits", "meta"}


class BundleError(ValueError):
    pass


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def export_bundle(cache, out_path: str | Path) -> dict:
    """Write a bundle from an open Cache. Returns the manifest."""
    out_path = Path(out_path)
    tmp_dir = Path(tempfile.mkdtemp(prefix="epss-bundle-"))
    data = tmp_dir / "data.sqlite"
    try:
        # VACUUM INTO makes a consistent copy of the whole database; we then keep only feed tables.
        cache.db.execute("VACUUM INTO ?", (str(data),))
        with sqlite3.connect(data) as copy:
            copy.execute("DROP TABLE IF EXISTS decisions")
            placeholders = ",".join("?" * len(FEED_META_KEYS))
            copy.execute(f"DELETE FROM meta WHERE key NOT IN ({placeholders})", FEED_META_KEYS)
            copy.commit()
            counts = {t: copy.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
                      for t in ("epss", "kev", "cve_record", "exploits")}
            copy.execute("VACUUM")
        manifest = {
            "format": FORMAT,
            "app_version": __version__,
            "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "counts": counts,
            "data_sha256": _sha256(data),
            "excluded": ["decisions", "settings", "logs", "reports"],
        }
        out_path.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("manifest.json", json.dumps(manifest, indent=2))
            zf.write(data, "data.sqlite")
        log.info("bundle written: %s (%s)", out_path, counts)
        return manifest
    finally:
        for f in tmp_dir.glob("*"):
            try:
                f.unlink()
            except OSError:
                pass
        try:
            tmp_dir.rmdir()
        except OSError:
            pass


def _read_manifest(zf: zipfile.ZipFile) -> dict:
    try:
        manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
    except (KeyError, ValueError, UnicodeDecodeError) as exc:
        raise BundleError("not an EPSS Desk bundle (manifest missing or unreadable)") from exc
    if manifest.get("format") != FORMAT:
        raise BundleError(f"bundle format {manifest.get('format')!r} is not supported by this version")
    return manifest


def import_bundle(cache, in_path: str | Path) -> dict:
    """Merge a bundle into an open Cache. Returns counts of rows written."""
    in_path = Path(in_path)
    if not zipfile.is_zipfile(in_path):
        raise BundleError("not a bundle file (not a zip archive)")
    tmp_dir = Path(tempfile.mkdtemp(prefix="epss-import-"))
    data = tmp_dir / "data.sqlite"
    try:
        with zipfile.ZipFile(in_path) as zf:
            manifest = _read_manifest(zf)
            info = zf.getinfo("data.sqlite")
            if info.file_size > MAX_DATA_BYTES:
                raise BundleError("bundle data is larger than the size limit")
            with zf.open("data.sqlite") as src, open(data, "wb") as dst:
                # Copy in chunks and re-check the size, in case the header lies.
                written = 0
                for chunk in iter(lambda: src.read(1 << 20), b""):
                    written += len(chunk)
                    if written > MAX_DATA_BYTES:
                        raise BundleError("bundle data is larger than the size limit")
                    dst.write(chunk)
        if _sha256(data) != manifest.get("data_sha256"):
            raise BundleError("checksum does not match: the bundle is damaged or was changed")
        with sqlite3.connect(f"file:{data}?mode=ro", uri=True) as src:
            tables = {r[0] for r in src.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if not REQUIRED_TABLES <= tables:
                raise BundleError("bundle is missing tables: " + ", ".join(sorted(REQUIRED_TABLES - tables)))
            epss = src.execute("SELECT cve, date, epss, percentile FROM epss").fetchall()
            kev = src.execute("SELECT cve, date_added, due_date, ransomware, vendor, product, name FROM kev").fetchall()
            records = src.execute("SELECT * FROM cve_record").fetchall()
            record_cols = [d[0] for d in src.execute("SELECT * FROM cve_record LIMIT 0").description]
            exploits = src.execute("SELECT cve, edb_id, date_published, verified, description FROM exploits").fetchall()
            meta = dict(src.execute("SELECT key, value FROM meta WHERE key IN (%s)"
                                    % ",".join("?" * len(FEED_META_KEYS)), FEED_META_KEYS).fetchall())

        counts = {"epss": 0, "kev": 0, "cve_record": 0, "exploits": 0}

        def merge() -> None:
            db = cache.db  # _write commits, or rolls back on error
            # Scores: keep the incoming value for each (cve, date); those are facts about a day.
            db.executemany("INSERT OR REPLACE INTO epss (cve, date, epss, percentile) VALUES (?, ?, ?, ?)", epss)
            counts["epss"] = len(epss)
            # KEV: replace the whole list when the bundle has a newer KEV timestamp.
            ours = cache.get_meta("kev_fetched_at") or ""
            theirs = meta.get("kev_fetched_at") or ""
            if kev and theirs >= ours:
                db.execute("DELETE FROM kev")
                db.executemany("INSERT INTO kev VALUES (?, ?, ?, ?, ?, ?, ?)", kev)
                counts["kev"] = len(kev)
            # CVE records: keep whichever copy was fetched later.
            placeholders = ",".join("?" * len(record_cols))
            for row in records:
                values = dict(zip(record_cols, row))
                existing = db.execute("SELECT fetched_at FROM cve_record WHERE cve=?", (values["cve"],)).fetchone()
                if existing is None or (existing[0] or "") < (values.get("fetched_at") or ""):
                    db.execute(f"INSERT OR REPLACE INTO cve_record ({','.join(record_cols)}) VALUES ({placeholders})",
                               tuple(row))
                    counts["cve_record"] += 1
            # Exploit index: replace as a whole when the bundle's copy is newer.
            if exploits and (meta.get("exploitdb_fetched_at") or "") >= (cache.get_meta("exploitdb_fetched_at") or ""):
                db.execute("DELETE FROM exploits")
                db.executemany("INSERT OR REPLACE INTO exploits VALUES (?, ?, ?, ?, ?)", exploits)
                counts["exploits"] = len(exploits)
            for key in FEED_META_KEYS:
                if key in meta and meta[key] >= (cache.get_meta(key) or ""):
                    db.execute("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", (key, meta[key]))

        cache._write(merge)
        log.info("bundle imported from %s: %s", in_path, counts)
        return {"manifest": manifest, "written": counts}
    finally:
        for f in tmp_dir.glob("*"):
            try:
                f.unlink()
            except OSError:
                pass
        try:
            tmp_dir.rmdir()
        except OSError:
            pass
