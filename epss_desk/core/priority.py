"""Priority rules.

The first matching rule wins. Thresholds are editable defaults chosen for this tool,
not an official standard.

Missing data is never treated as zero. When EPSS or CVSS is unknown, every possible
value is tried. If the outcome depends on the missing value, the record is marked
provisional and the more urgent priority is shown, so a gap cannot hide a risk.
"""

from __future__ import annotations

from dataclasses import dataclass
from itertools import product
from typing import Optional

from .models import CveRecord


@dataclass(frozen=True)
class Thresholds:
    epss: float = 0.1
    cvss: float = 7.0


DEFAULT_THRESHOLDS = Thresholds()


def _rule(kev: bool, epss_high: bool, cvss_high: bool) -> int:
    if kev:
        return 1
    if epss_high and cvss_high:
        return 2
    if epss_high:
        return 3
    if cvss_high:
        return 4
    return 5


def _options(value: Optional[float], threshold: float) -> list[bool]:
    if value is None:
        return [True, False]  # unknown: try both
    return [value >= threshold]


def assign(rec: CveRecord, thresholds: Thresholds = DEFAULT_THRESHOLDS) -> CveRecord:
    """Fill in rec.priority, rec.reason and rec.provisional from its data. Returns rec."""
    outcomes = {
        _rule(rec.kev, e_hi, c_hi)
        for e_hi, c_hi in product(
            _options(rec.epss, thresholds.epss), _options(rec.cvss, thresholds.cvss)
        )
    }
    priority = min(outcomes)
    rec.priority = priority
    rec.provisional = len(outcomes) > 1

    parts: list[str] = []
    if rec.kev:
        added = f" on {rec.kev_date_added}" if rec.kev_date_added else ""
        parts.append(f"listed in CISA KEV{added}")
    if rec.epss is None:
        parts.append("EPSS unknown")
    else:
        parts.append(f"EPSS {rec.epss:.4f}" + (" (high)" if rec.epss >= thresholds.epss else ""))
    if rec.cvss is None:
        parts.append("CVSS unknown")
    else:
        source = f" [{rec.cvss_source}]" if rec.cvss_source else ""
        parts.append(f"CVSS {rec.cvss:.1f}{source}" + (" (high)" if rec.cvss >= thresholds.cvss else ""))
    reason = "; ".join(parts)
    if rec.provisional:
        reason += f". Provisional: priority {priority} is the most urgent it could be; missing data may lower it"
    rec.reason = reason
    return rec
