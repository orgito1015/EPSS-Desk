"""Turn reports into a list of CVE ids, with the place each one was seen.

Imported files are untrusted: size is limited, XML containing a DTD or entities is
refused (no entity expansion), and the importers only read text.
"""

from __future__ import annotations

import csv
import io
import json
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .models import find_cves, normalize_cve

MAX_IMPORT_BYTES = 25 * 1024 * 1024
MAX_CVES = 50_000


class ImportFailed(ValueError):
    """The input could not be read as a supported report."""


@dataclass
class ImportResult:
    format: str
    cves: dict[str, list[str]] = field(default_factory=dict)  # cve -> where it was seen
    warnings: list[str] = field(default_factory=list)

    def add(self, cve: Optional[str], where: str) -> None:
        if not cve:
            return
        places = self.cves.setdefault(cve, [])
        if where and where not in places:
            places.append(where)
        if len(self.cves) > MAX_CVES:
            raise ImportFailed(f"more than {MAX_CVES} distinct CVEs in one import")

    def add_text(self, text: str, where: str) -> None:
        for cve in find_cves(text):
            self.add(cve, where)


def read_input(path: str | Path) -> bytes:
    p = Path(path)
    if p.stat().st_size > MAX_IMPORT_BYTES:
        raise ImportFailed(f"{p.name} is larger than {MAX_IMPORT_BYTES // (1024 * 1024)} MB")
    return p.read_bytes()


def import_file(path: str | Path) -> ImportResult:
    raw = read_input(path)
    return import_bytes(raw, Path(path).name)


def import_text(text: str, name: str = "pasted text") -> ImportResult:
    return import_bytes(text.encode("utf-8"), name)


def collect(paths: list[str], texts: list[str] | None = None) -> tuple[dict[str, list[str]], list[str]]:
    """Merge several files (use '-' for standard input) and pasted texts into one CVE map."""
    cves: dict[str, list[str]] = {}
    warnings: list[str] = []
    sources: list[tuple[str, ImportResult]] = []
    for path in paths:
        if path == "-":
            import sys
            sources.append(("stdin", import_bytes(sys.stdin.buffer.read(MAX_IMPORT_BYTES + 1), "stdin")))
        else:
            sources.append((Path(path).name, import_file(path)))
    for i, text in enumerate(texts or [], 1):
        sources.append((f"pasted text {i}", import_text(text, f"pasted text {i}")))
    for name, res in sources:
        for cve, places in res.cves.items():
            merged = cves.setdefault(cve, [])
            for place in places:
                entry = f"{name}: {place}"
                if entry not in merged:
                    merged.append(entry)
        warnings.extend(f"{name}: {w}" for w in res.warnings)
    return cves, warnings


def import_bytes(raw: bytes, name: str = "input") -> ImportResult:
    if len(raw) > MAX_IMPORT_BYTES:
        raise ImportFailed("input is larger than the size limit")
    text = raw.decode("utf-8-sig", errors="replace")
    lower = name.lower()
    stripped = text.lstrip()

    if lower.endswith(".cdx.json") or (stripped.startswith("{") and '"bomFormat"' in text[:2000]):
        return _cyclonedx(text)
    if stripped.startswith("<"):
        return _xml(text)
    if lower.endswith(".csv") or lower.endswith(".tsv"):
        return _csv(text)
    if stripped.startswith("{") or stripped.startswith("["):
        if _looks_like_nuclei_lines(text):
            return _nuclei(text)
        return _json(text)
    if "Nmap scan report for" in text or "Host:" in text and "Ports:" in text:
        return _nmap_text(text)
    if "[" in text and re.search(r"\[(critical|high|medium|low|info)\]", text, re.IGNORECASE):
        return _text(text, fmt="nuclei-text")
    return _text(text)


# --- plain text ---------------------------------------------------------------

def _text(text: str, fmt: str = "text") -> ImportResult:
    res = ImportResult(format=fmt)
    host = None
    for lineno, line in enumerate(text.splitlines(), 1):
        m = re.search(r"Nmap scan report for (\S+)", line)
        if m:
            host = m.group(1)
        res.add_text(line, f"line {lineno}" + (f" host {host}" if host else ""))
    if not res.cves:
        res.warnings.append("no CVE identifiers found")
    return res


def _nmap_text(text: str) -> ImportResult:
    res = _text(text, fmt="nmap-text")
    return res


# --- CSV / TSV ----------------------------------------------------------------

def _csv(text: str) -> ImportResult:
    res = ImportResult(format="csv")
    dialect = "excel-tab" if text.count("\t") > text.count(",") else "excel"
    reader = csv.reader(io.StringIO(text), dialect=dialect)
    header: list[str] = []
    for n, row in enumerate(reader, 1):
        if n == 1:
            header = [c.strip().lower() for c in row]
        for idx, cell in enumerate(row):
            label = header[idx] if idx < len(header) and header[idx] else f"col{idx + 1}"
            for cve in find_cves(cell):
                res.add(cve, f"row {n} {label}")
    if not res.cves:
        res.warnings.append("no CVE identifiers found in the CSV")
    return res


# --- JSON ---------------------------------------------------------------------

def _json(text: str) -> ImportResult:
    res = ImportResult(format="json")
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ImportFailed(f"invalid JSON: {exc.msg}") from exc
    _walk(data, res, "$")
    if not res.cves:
        res.warnings.append("no CVE identifiers found in the JSON")
    return res


def _walk(node, res: ImportResult, path: str) -> None:
    if isinstance(node, dict):
        for key, value in node.items():
            _walk(value, res, f"{path}.{key}")
    elif isinstance(node, list):
        for i, value in enumerate(node):
            _walk(value, res, f"{path}[{i}]")
    elif isinstance(node, str):
        res.add_text(node, path)


def _looks_like_nuclei_lines(text: str) -> bool:
    first = next((ln for ln in text.splitlines() if ln.strip()), "")
    return first.startswith("{") and '"template-id"' in first


def _nuclei(text: str) -> ImportResult:
    res = ImportResult(format="nuclei-jsonl")
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            res.warnings.append(f"line {n}: not valid JSON, skipped")
            continue
        target = item.get("matched-at") or item.get("host") or ""
        template = item.get("template-id", "")
        where = f"{template} at {target}".strip()
        classification = (item.get("info") or {}).get("classification") or {}
        ids = classification.get("cve-id") or []
        if isinstance(ids, str):
            ids = [ids]
        for cve_id in ids:
            res.add(normalize_cve(cve_id), where)
        res.add_text(json.dumps(item.get("info", {})), where)
    return res


# --- XML (Nmap XML, generic XML) ----------------------------------------------

def _xml(text: str) -> ImportResult:
    head = text[:4096].upper()
    if "<!DOCTYPE" in text.upper() or "<!ENTITY" in text.upper():
        raise ImportFailed("XML with a DTD or entity declarations is refused for safety")
    if "<!DOCTYPE" in head:
        raise ImportFailed("XML with a DTD is refused for safety")
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise ImportFailed(f"invalid XML: {exc}") from exc
    if root.tag == "nmaprun":
        return _nmap_xml(root)
    if root.tag == "NessusClientData_v2":
        return _nessus_xml(root)
    if root.find(".//nvt") is not None:
        return _openvas_xml(root)
    res = ImportResult(format="xml")
    for el in root.iter():
        if el.text:
            res.add_text(el.text, el.tag)
        for name, value in el.attrib.items():
            res.add_text(value, f"{el.tag}@{name}")
    if not res.cves:
        res.warnings.append("no CVE identifiers found in the XML")
    return res


def _nessus_xml(root: ET.Element) -> ImportResult:
    """Nessus .nessus export: one ReportItem per finding, with its <cve> tags."""
    res = ImportResult(format="nessus-xml")
    for host in root.iter("ReportHost"):
        name = host.get("name", "?")
        for item in host.iter("ReportItem"):
            where = f"{name}:{item.get('port', '?')} {item.get('pluginName', '')}".strip()
            for cve_el in item.iter("cve"):
                for cve in find_cves(cve_el.text or ""):
                    res.add(cve, where)
    if not res.cves:
        res.warnings.append("no CVE tags in the Nessus file; only findings with a CVE reference can be ranked")
    return res


def _openvas_xml(root: ET.Element) -> ImportResult:
    """OpenVAS / Greenbone report: one <result> per finding, with CVEs in <nvt><cve>."""
    res = ImportResult(format="openvas-xml")
    for result in root.iter("result"):
        nvt = result.find("nvt")
        if nvt is None:
            continue
        where = f"{result.findtext('host') or '?'}:{result.findtext('port') or '?'} {result.findtext('name') or ''}".strip()
        for cve in find_cves(nvt.findtext("cve") or ""):
            res.add(cve, where)
    if not res.cves:
        res.warnings.append("no CVE references in the OpenVAS report")
    return res


def _nmap_xml(root: ET.Element) -> ImportResult:
    res = ImportResult(format="nmap-xml")
    for host in root.iter("host"):
        addr = host.find("address")
        ip = addr.get("addr") if addr is not None else "?"
        for port in host.iter("port"):
            svc = port.find("service")
            svc_name = svc.get("name", "") if svc is not None else ""
            where = f"{ip}:{port.get('portid', '?')}" + (f" {svc_name}" if svc_name else "")
            for script in port.iter("script"):
                for elem in script.iter("elem"):
                    cve = normalize_cve(elem.text or "")
                    if cve:
                        res.add(cve, where + f" ({script.get('id', 'script')})")
                for cve in find_cves(script.get("output", "")):
                    res.add(cve, where + f" ({script.get('id', 'script')})")
        for script in host.iter("hostscript"):
            res.add_text(script.get("output", ""), f"{ip} (host script)")
    if not res.cves:
        res.warnings.append("no CVE identifiers in the Nmap XML; run NSE vulners or vulscan to get them")
    return res


# --- CycloneDX SBOM -----------------------------------------------------------

def _cyclonedx(text: str) -> ImportResult:
    res = ImportResult(format="cyclonedx")
    try:
        bom = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ImportFailed(f"invalid CycloneDX JSON: {exc.msg}") from exc
    if not isinstance(bom, dict) or bom.get("bomFormat") != "CycloneDX":
        raise ImportFailed("not a CycloneDX JSON document")
    vulns = bom.get("vulnerabilities") or []
    components = bom.get("components") or []
    for vuln in vulns:
        vid = normalize_cve(vuln.get("id", ""))
        affects = ", ".join(a.get("ref", "?") for a in vuln.get("affects", [])[:5])
        res.add(vid, f"SBOM affects {affects}" if affects else "SBOM")
        if not vid:
            for ref in vuln.get("references", []) or []:
                res.add(normalize_cve(ref.get("id", "")), "SBOM reference")
    if not vulns:
        res.warnings.append(
            f"SBOM lists {len(components)} components but no vulnerabilities; "
            "EPSS Desk ranks CVEs only, and matching components to CVEs is not part of version 1.0"
        )
    return res
