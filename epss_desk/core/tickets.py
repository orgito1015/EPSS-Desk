"""Ticket export: one row per CVE, in the columns Jira and GitLab issue import understand.

Jira's CSV importer maps the columns by name (Summary, Issue Type, Priority, Labels, Description,
Due Date). GitLab's issue import accepts Title, Description, Labels and Due Date. The file uses
both sets of names so either can read it. Priority names follow Jira's defaults; if your project
uses a different scheme, rename them in the importer's column mapping.
"""

from __future__ import annotations

import csv
import io

from .models import CveRecord, PRIORITY_LABELS

JIRA_PRIORITY = {1: "Highest", 2: "High", 3: "Medium", 4: "Low", 5: "Lowest"}
COLUMNS = ["Summary", "Title", "Issue Type", "Priority", "Labels", "Description", "Due Date",
           "CVE", "EPSS", "CVSS", "KEV", "Priority (EPSS Desk)", "Reason"]


def _description(r: CveRecord) -> str:
    lines = [
        f"Priority {r.priority} ({PRIORITY_LABELS.get(r.priority, '')})"
        + (" - provisional, some data is missing" if r.provisional else ""),
        f"Why: {r.reason}",
        "EPSS: " + ("unknown" if r.epss is None else f"{r.epss:.4f}") + (f" on {r.epss_date}" if r.epss_date else ""),
        "CVSS: " + ("unknown" if r.cvss is None else f"{r.cvss:.1f} ({r.cvss_source or 'source unknown'})"),
    ]
    if r.kev:
        lines.append(f"CISA KEV: listed {r.kev_date_added or 'date unknown'}; due {r.kev_due_date or 'not stated'}")
    if r.exploit_count:
        lines.append(f"Public exploits (ExploitDB): {r.exploit_count} ({', '.join(r.exploit_ids[:5])})")
    if r.seen_in:
        lines.append("Found in: " + ", ".join(sorted(r.seen_in)[:10]))
    if r.description:
        lines.append("")
        lines.append(r.description[:800])
    return "\n".join(lines)


def to_tickets_csv(records: list[CveRecord]) -> str:
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(COLUMNS)
    for r in records:
        labels = ["epss-desk", f"p{r.priority}"] + (["kev"] if r.kev else [])
        summary = f"{r.cve}: priority {r.priority} ({PRIORITY_LABELS.get(r.priority, '')})"
        due = r.kev_due_date or ""
        writer.writerow([
            summary, summary, "Task", JIRA_PRIORITY.get(r.priority, "Medium"), " ".join(labels),
            _description(r), due, r.cve,
            "" if r.epss is None else f"{r.epss:.4f}",
            "" if r.cvss is None else f"{r.cvss:.1f}",
            "yes" if r.kev else "no", r.priority, r.reason,
        ])
    return out.getvalue()
