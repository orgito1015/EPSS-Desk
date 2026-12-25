"""Reports: CSV, JSON and a standalone HTML page. All imported text is escaped in HTML."""

from __future__ import annotations

import csv
import html
import io
import json
from datetime import datetime, timezone
from typing import Iterable

from .. import __version__
from .engine import Change, sort_key
from .models import PRIORITY_LABELS, CveRecord

CSV_FIELDS = [
    "priority", "label", "cve", "epss", "percentile", "epss_date", "cvss", "cvss_version",
    "cvss_source", "kev", "kev_date_added", "kev_due_date", "kev_ransomware", "provisional",
    "reason", "description", "published", "seen_in", "warnings",
]


def _row(rec: CveRecord) -> dict:
    return {
        "priority": rec.priority,
        "label": rec.label,
        "cve": rec.cve,
        "epss": "" if rec.epss is None else f"{rec.epss:.5f}",
        "percentile": "" if rec.percentile is None else f"{rec.percentile:.5f}",
        "epss_date": rec.epss_date or "",
        "cvss": "" if rec.cvss is None else f"{rec.cvss:.1f}",
        "cvss_version": rec.cvss_version or "",
        "cvss_source": rec.cvss_source or "",
        "kev": "yes" if rec.kev else "no",
        "kev_date_added": rec.kev_date_added or "",
        "kev_due_date": rec.kev_due_date or "",
        "kev_ransomware": rec.kev_ransomware or "",
        "provisional": "yes" if rec.provisional else "no",
        "reason": rec.reason,
        "description": rec.description or "",
        "published": rec.published or "",
        "seen_in": "; ".join(rec.seen_in),
        "warnings": "; ".join(rec.warnings),
    }


def to_csv(records: Iterable[CveRecord]) -> str:
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=CSV_FIELDS)
    writer.writeheader()
    for rec in sorted(records, key=sort_key):
        writer.writerow(_row(rec))
    return buf.getvalue()


def _meta(warnings: list[str], as_of: str | None) -> dict:
    return {
        "generated_utc": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "tool": f"EPSS Desk {__version__}",
        "as_of": as_of,
        "priority_rules": {str(k): v for k, v in PRIORITY_LABELS.items()},
        "sources": ["FIRST EPSS", "CISA KEV", "NVD", "CVE.org (CVSS fallback)"],
        "warnings": warnings,
    }


def to_json(records: Iterable[CveRecord], warnings: list[str] | None = None, as_of: str | None = None,
            changes: list[Change] | None = None) -> str:
    recs = sorted(records, key=sort_key)
    doc = {"meta": _meta(warnings or [], as_of), "results": [r.to_dict() for r in recs]}
    if changes is not None:
        doc["changes"] = [c.to_dict() for c in changes]
    return json.dumps(doc, indent=2, ensure_ascii=False)


SARIF_LEVEL = {1: "error", 2: "error", 3: "warning", 4: "note", 5: "note"}


def to_sarif(records: Iterable[CveRecord], warnings: list[str] | None = None) -> str:
    """SARIF 2.1.0, for GitHub code scanning and other CI tools. One result per CVE."""
    recs = sorted(records, key=sort_key)
    rules, results, seen_rules = [], [], set()
    for r in recs:
        if r.cve not in seen_rules:
            seen_rules.add(r.cve)
            rules.append({
                "id": r.cve,
                "shortDescription": {"text": f"{r.cve} priority {r.priority} ({r.label})"},
                "fullDescription": {"text": (r.description or "No description cached.")[:1000]},
                "helpUri": f"https://nvd.nist.gov/vuln/detail/{r.cve}",
            })
        results.append({
            "ruleId": r.cve,
            "level": SARIF_LEVEL[r.priority],
            "message": {"text": r.reason},
            "properties": {
                "priority": r.priority,
                "label": r.label,
                "epss": r.epss,
                "cvss": r.cvss,
                "cvssSource": r.cvss_source,
                "kev": r.kev,
                "provisional": r.provisional,
                "seenIn": r.seen_in,
            },
        })
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "EPSS Desk", "version": __version__, "rules": rules}},
            "invocations": [{"executionSuccessful": True,
                             "toolExecutionNotifications": [{"message": {"text": w}} for w in (warnings or [])]}],
            "results": results,
        }],
    }
    return json.dumps(doc, indent=2, ensure_ascii=False)


_CSS = """
body{font-family:system-ui,Segoe UI,Arial,sans-serif;margin:2rem;color:#1d2330;background:#fafbfc}
h1{font-size:1.5rem;margin-bottom:.2rem} .muted{color:#667085;font-size:.9rem}
table{border-collapse:collapse;width:100%;margin-top:1rem;background:#fff;font-size:.9rem}
th,td{border-bottom:1px solid #e4e7ec;padding:.45rem .6rem;text-align:left;vertical-align:top}
th{background:#f2f4f7;position:sticky;top:0}
.p1{background:#fde2e2;color:#8a1c1c;font-weight:600} .p2{background:#fdebd3;color:#8a4b00;font-weight:600}
.p3{background:#fff7c2;color:#6b5a00} .p4{background:#e3f0ff;color:#0b4a8a} .p5{background:#eef2f6;color:#475467}
.badge{display:inline-block;padding:.1rem .45rem;border-radius:.3rem;font-size:.8rem}
.kev{background:#8a1c1c;color:#fff} .prov{background:#eef2f6;color:#475467}
.desc{max-width:34rem} code{font-size:.85rem}
"""


def to_html(records: Iterable[CveRecord], warnings: list[str] | None = None, as_of: str | None = None,
            title: str = "EPSS Desk priority report") -> str:
    recs = sorted(records, key=sort_key)
    esc = html.escape
    counts = {p: sum(1 for r in recs if r.priority == p) for p in PRIORITY_LABELS}
    summary = " · ".join(f"P{p} {esc(PRIORITY_LABELS[p])}: {counts[p]}" for p in PRIORITY_LABELS)
    rows = []
    for r in recs:
        kev = '<span class="badge kev">KEV</span>' if r.kev else ""
        prov = ' <span class="badge prov">provisional</span>' if r.provisional else ""
        epss = "unknown" if r.epss is None else f"{r.epss:.4f} (p{(r.percentile or 0) * 100:.1f})"
        cvss = "unknown" if r.cvss is None else f"{r.cvss:.1f} {esc(r.cvss_source or '')}"
        rows.append(
            f"<tr><td class='p{r.priority}'>{r.priority}<br><small>{esc(r.label)}</small></td>"
            f"<td><code>{esc(r.cve)}</code> {kev}{prov}</td>"
            f"<td>{esc(epss)}</td><td>{esc(cvss)}</td>"
            f"<td class='desc'>{esc(r.description or '')}<br><small class='muted'>{esc(r.reason)}</small></td>"
            f"<td><small>{esc('; '.join(r.seen_in))}</small></td></tr>"
        )
    warn_html = "".join(f"<li>{esc(w)}</li>" for w in (warnings or []))
    warn_block = f"<h2>Notes</h2><ul class='muted'>{warn_html}</ul>" if warn_html else ""
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    as_of_text = f" · evidence as of {esc(as_of)}" if as_of else ""
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>{esc(title)}</title><style>{_CSS}</style></head>
<body>
<h1>{esc(title)}</h1>
<div class="muted">Generated {esc(generated)} by EPSS Desk {esc(__version__)}{as_of_text} · {len(recs)} CVE(s)</div>
<div class="muted">{summary}</div>
<table><thead><tr><th>Priority</th><th>CVE</th><th>EPSS</th><th>CVSS</th><th>Description and reason</th><th>Seen in</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table>
{warn_block}
<p class="muted">A priority is guidance. Check whether each system is exposed and how much it matters before acting.</p>
</body></html>
"""
