"""Offline fixtures: a fake HTTP layer that answers like FIRST, CISA, NVD and CVE.org."""

from __future__ import annotations

import gzip
import json
import tempfile
from pathlib import Path
from typing import Optional

from epss_desk.core import sources
from epss_desk.core.cache import Cache
from epss_desk.core.engine import Engine

SCORE_DATE = "2026-12-24"
ARCHIVE_DATE = "2022-01-01"  # the API has no history for this date; the daily archive does

# Current EPSS scores (the daily file and the API without a date).
EPSS_NOW = {
    "CVE-2021-44228": 0.97,   # Log4Shell
    "CVE-2023-4863": 0.091,   # just below the 0.1 threshold
    "CVE-2019-0708": 0.93,    # BlueKeep
    "CVE-2024-0001": 0.02,    # no NVD or CVE.org record
    "CVE-2010-0001": 0.001,
}

# EPSS on 2021-12-09, the day before Log4Shell was added to KEV.
EPSS_2021_12_09 = {"CVE-2021-44228": 0.52, "CVE-2019-0708": 0.93}

NVD = {
    "CVE-2021-44228": {"cvss": 10.0, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                        "desc": "Apache Log4j2 JNDI features allow remote code execution."},
    "CVE-2019-0708": {"cvss": 9.8, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                       "desc": "A remote code execution vulnerability in Remote Desktop Services."},
    "CVE-2010-0001": {"cvss": 5.0, "vector": "CVSS:2.0/AV:N/AC:L/Au:N/C:N/I:N/A:P",
                       "desc": "Low-impact test entry <script>alert(1)</script>."},
    # CVE-2023-4863 has an NVD entry with no CVSS score, as happens since NVD stopped enriching everything.
    "CVE-2023-4863": {"cvss": None, "vector": None, "desc": "Heap buffer overflow in libwebp."},
}

CNA_RECORDS = {
    "CVE-2023-4863": {
        "cveMetadata": {"assignerShortName": "chrome", "datePublished": "2023-09-12T00:00:00Z"},
        "containers": {"cna": {
            "descriptions": [{"lang": "en", "value": "Heap buffer overflow in libwebp (CNA text)."}],
            "metrics": [{"cvssV3_1": {"baseScore": 8.8, "baseSeverity": "HIGH",
                                       "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"}}],
        }},
    },
}

KEV = [
    {"cveID": "CVE-2021-44228", "dateAdded": "2021-12-10", "dueDate": "2021-12-24",
     "knownRansomwareCampaignUse": "Known", "vendorProject": "Apache", "product": "Log4j",
     "vulnerabilityName": "Apache Log4j2 Remote Code Execution"},
    {"cveID": "CVE-2019-0708", "dateAdded": "2019-05-30", "dueDate": "2019-06-13",
     "knownRansomwareCampaignUse": "Known", "vendorProject": "Microsoft", "product": "RDP",
     "vulnerabilityName": "Microsoft RDP RCE"},
]


EXPLOITDB_CSV = "\n".join([
    "id,file,description,date_published,author,type,platform,port,date_added,date_updated,verified,codes,tags,aliases,screenshot_url,application_url,source_url",
    '50592,exploits/java/remote/50592.py,"Apache Log4j 2 RCE",2021-12-14,kozmer,remote,java,,2021-12-14,2026-12-18,1,CVE-2021-44228,,Log4Shell,,,',
    '50593,exploits/java/remote/50593.py,"Log4j two CVEs",2021-12-15,someone,remote,java,,2021-12-15,2026-12-18,0,CVE-2021-44228;CVE-2021-45046,,,,,',
    '1001,exploits/linux/dos/1001.c,"Low impact test",2010-01-01,someone,dos,linux,,2010-01-01,2010-01-01,0,CVE-2010-0001,,,,,',
    '1002,exploits/linux/dos/1002.c,"No CVE here",2010-01-01,someone,dos,linux,,2010-01-01,2010-01-01,0,,,,,,',
]) + "\n"


def _bulk_gz() -> bytes:
    lines = [f"#model_version:v2023.03.01,score_date:{SCORE_DATE}T00:00:00+0000", "cve,epss,percentile"]
    for cve, score in EPSS_NOW.items():
        lines.append(f"{cve},{score},{min(score * 1.1, 1):.5f}")
    return gzip.compress(("\n".join(lines) + "\n").encode("utf-8"))


class FakeHttp:
    """Serves the fixtures. Set offline=True to simulate a machine with no internet."""

    def __init__(self, offline: bool = False):
        self.offline = offline
        self.calls: list[str] = []

    def get(self, url: str, params: Optional[dict] = None, headers: Optional[dict] = None) -> bytes:
        self.calls.append(url)
        if self.offline:
            raise sources.SourceError("cannot reach the test network")
        params = params or {}
        if url == sources.EPSS_BULK:
            return _bulk_gz()
        if url.startswith("https://epss.cyentia.com/epss_scores-") and url != sources.EPSS_BULK:
            day = url.split("epss_scores-")[1].split(".csv.gz")[0]
            if day != ARCHIVE_DATE:
                raise sources.SourceNotFound(url)
            lines = [f"#model_version:v2023.03.01,score_date:{day}T00:00:00+0000", "cve,epss,percentile",
                     f"CVE-2021-44228,0.3,0.9"]
            return gzip.compress(("\n".join(lines) + "\n").encode())
        if url == sources.EXPLOITDB_URL:
            return EXPLOITDB_CSV.encode("utf-8")
        if url == sources.KEV_URL:
            return json.dumps({"vulnerabilities": KEV}).encode()
        if url == sources.EPSS_API:
            cves = [c for c in params.get("cve", "").split(",") if c]
            table = EPSS_2021_12_09 if params.get("date") == "2021-12-09" else EPSS_NOW
            if params.get("date") and params["date"] != "2021-12-09":
                table = {}
            data = []
            for c in cves:
                if c in table:
                    day = params.get("date", SCORE_DATE)
                    data.append({"cve": c, "epss": str(table[c]), "percentile": str(min(table[c] * 1.1, 1)),
                                 "date": day})
            return json.dumps({"status": "OK", "data": data}).encode()
        if url == sources.NVD_API:
            cve = params.get("cveId", "")
            entry = NVD.get(cve)
            if entry is None:
                return json.dumps({"vulnerabilities": []}).encode()
            metrics = {}
            if entry["cvss"] is not None:
                metrics["cvssMetricV31"] = [{"type": "Primary", "cvssData": {
                    "version": "3.1", "baseScore": entry["cvss"], "vectorString": entry["vector"]}}]
            return json.dumps({"vulnerabilities": [{"cve": {
                "id": cve, "published": "2021-12-10T10:15:00.000",
                "descriptions": [{"lang": "en", "value": entry["desc"]}],
                "metrics": metrics}}]}).encode()
        if url.startswith(sources.CVE_ORG_API.split("{")[0]):
            cve = url.rsplit("/", 1)[-1]
            if cve in CNA_RECORDS:
                return json.dumps(CNA_RECORDS[cve]).encode()
            raise sources.SourceNotFound(url)
        raise sources.SourceError(f"unexpected URL in test: {url}")


def make_engine(cache_dir: Path, http: Optional[FakeHttp] = None) -> Engine:
    return Engine(Cache(cache_dir / "cache.sqlite"), http=http or FakeHttp(), nvd_api_key="test-key")


def temp_dir() -> Path:
    return Path(tempfile.mkdtemp(prefix="epss-desk-test-"))
