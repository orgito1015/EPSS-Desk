"""Data types and CVE-id helpers."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from typing import Optional

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,19}\b", re.IGNORECASE)

PRIORITY_LABELS = {
    1: "Fix now",
    2: "Fix soon",
    3: "Review exposure",
    4: "Schedule",
    5: "Normal patch cycle",
}


def normalize_cve(value: str) -> Optional[str]:
    """Return the canonical CVE id ('CVE-2021-44228') or None if the text is not one."""
    if not isinstance(value, str):
        return None
    text = value.strip()
    if re.fullmatch(r"CVE-\d{4}-\d{4,19}", text, re.IGNORECASE):
        return text.upper()
    return None


def find_cves(text: str) -> list[str]:
    """Every CVE id found in free text, in order, without duplicates."""
    seen: dict[str, None] = {}
    for match in CVE_RE.finditer(text or ""):
        seen.setdefault(match.group(0).upper(), None)
    return list(seen)


@dataclass
class CveRecord:
    """Everything EPSS Desk knows about one CVE at one point in time."""

    cve: str
    priority: int = 5
    reason: str = ""
    provisional: bool = False
    epss: Optional[float] = None
    percentile: Optional[float] = None
    epss_date: Optional[str] = None
    cvss: Optional[float] = None
    cvss_version: Optional[str] = None
    cvss_vector: Optional[str] = None
    cvss_source: Optional[str] = None  # "NVD", "CNA:<assigner>" or None when unknown
    description: Optional[str] = None
    published: Optional[str] = None
    kev: bool = False
    kev_date_added: Optional[str] = None
    kev_due_date: Optional[str] = None
    kev_ransomware: Optional[str] = None
    exploit_count: int = 0  # public exploits in the ExploitDB index (signal only, not in the rules)
    exploit_ids: list[str] = field(default_factory=list)
    as_of: Optional[str] = None
    seen_in: list[str] = field(default_factory=list)
    assets: list[str] = field(default_factory=list)  # names from the asset list that match (reason text only)
    warnings: list[str] = field(default_factory=list)

    @property
    def label(self) -> str:
        return PRIORITY_LABELS[self.priority]

    def to_dict(self) -> dict:
        data = asdict(self)
        data["label"] = self.label
        return data
