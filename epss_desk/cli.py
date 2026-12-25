"""Command line. Same engine as the window, so the same input gives the same answers.

Run without arguments to open the window.

Exit codes: 0 ok, 2 error, 3 --fail-on threshold reached, 130 cancelled (Ctrl+C).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Optional

from . import __version__
from .core import reports
from .core.cache import default_data_dir, to_json
from .core.config import ConfigError, load_settings, settings_path
from .core.assets import AssetError
from .core.engine import Cancelled, Engine, open_engine, sort_key
from .core.importers import ImportFailed, collect
from .core.models import CveRecord, normalize_cve
from .core.bundle import BundleError, export_bundle, import_bundle
from .core.sources import SourceError
from .core.tickets import to_tickets_csv
from .logsetup import get_logger, setup_logging

EXIT_OK, EXIT_ERROR, EXIT_GATE, EXIT_CANCELLED = 0, 2, 3, 130
log = get_logger("cli")


def _progress(msg: str, fraction: Optional[float] = None) -> None:
    print(f"[epss-desk] {msg}", file=sys.stderr)


def _engine(args) -> Engine:
    return open_engine(getattr(args, "data_dir", None))


def _table(records: list[CveRecord]) -> str:
    lines = [f"{'PRI':<4}{'CVE':<20}{'EPSS':>8}{'CVSS':>6}  {'KEV':<4}REASON"]
    for r in sorted(records, key=sort_key):
        epss = "  n/a" if r.epss is None else f"{r.epss:8.4f}"
        cvss = "  n/a" if r.cvss is None else f"{r.cvss:6.1f}"
        mark = "?" if r.provisional else " "
        lines.append(f"{str(r.priority) + mark:<4}{r.cve:<20}{epss:>8}{cvss:>6}  {'yes' if r.kev else 'no':<4}{r.reason}")
    return "\n".join(lines)


def _print_warnings(warnings: list[str]) -> None:
    for w in dict.fromkeys(warnings):
        print(f"note: {w}", file=sys.stderr)


def _write_or_print(text: str, out: Optional[str]) -> None:
    if out and out != "-":
        Path(out).write_text(text, encoding="utf-8", newline="")
        print(f"wrote {out}", file=sys.stderr)
    else:
        sys.stdout.write(text if text.endswith("\n") else text + "\n")


def _render(records: list[CveRecord], warnings: list[str], fmt: str, out: Optional[str], as_of: Optional[str]) -> None:
    """Pick the output by --format or by the -o file extension."""
    if out:
        lower = out.lower()
        if lower.endswith(".tickets.csv"):
            fmt = "tickets"
        elif lower.endswith(".csv"):
            fmt = "csv"
        elif lower.endswith((".html", ".htm")):
            fmt = "html"
        elif lower.endswith(".sarif"):
            fmt = "sarif"
        elif lower.endswith(".json"):
            fmt = "json"
    if fmt == "csv":
        text = reports.to_csv(records)
    elif fmt == "tickets":
        text = to_tickets_csv(records)
    elif fmt == "json":
        text = reports.to_json(records, warnings, as_of)
    elif fmt == "html":
        text = reports.to_html(records, warnings, as_of)
    elif fmt == "sarif":
        text = reports.to_sarif(records, warnings)
    else:
        print(_table(records))
        counts = {p: sum(1 for r in records if r.priority == p) for p in range(1, 6)}
        print("\n" + "  ".join(f"P{p}={n}" for p, n in counts.items()) + f"   total={len(records)}")
        return
    _write_or_print(text, out)


def _gate(records: list[CveRecord], fail_on: Optional[int]) -> int:
    """--fail-on N: exit 3 if any CVE is at priority N or more urgent. For CI pipelines."""
    if fail_on is None:
        return EXIT_OK
    hits = [r for r in records if r.priority <= fail_on]
    if hits:
        print(f"gate: {len(hits)} CVE(s) at priority {fail_on} or higher: "
              + ", ".join(r.cve for r in sorted(hits, key=sort_key)[:10]), file=sys.stderr)
        return EXIT_GATE
    return EXIT_OK


def cmd_update(args) -> int:
    eng = _engine(args)
    status = eng.refresh_feeds(force=args.force, progress=_progress)
    for name, text in status.items():
        print(f"{name}: {text}")
    print(f"cache: {eng.cache.path}")
    return EXIT_OK


def cmd_lookup(args) -> int:
    eng = _engine(args)
    result = eng.enrich(args.cves, as_of=args.as_of, offline=args.offline, progress=_progress)
    _print_warnings(result.warnings)
    if args.format == "json":
        _write_or_print(reports.to_json(result.records, result.warnings, args.as_of), args.output)
    else:
        for rec in sorted(result.records, key=sort_key):
            print(f"{rec.cve}  priority {rec.priority} ({rec.label})" + ("  provisional" if rec.provisional else ""))
            print(f"  {rec.reason}")
            print(f"  {rec.description or 'no description cached'}")
            if rec.epss_date and rec.percentile is not None:
                print(f"  EPSS {rec.epss:.4f} (percentile {rec.percentile:.4f}) on {rec.epss_date}")
            print()
    return EXIT_OK


def _load_report(args) -> tuple[dict, list[str]]:
    if not args.files and not args.text:
        raise SystemExit("give at least one report file (or '-') or --text")
    cves, warnings = collect(args.files, args.text or [])
    if not cves:
        raise SystemExit("no CVE identifiers found in the input")
    return cves, warnings


def cmd_rank(args) -> int:
    eng = _engine(args)
    if args.assets:
        try:
            eng.use_assets(args.assets)
        except AssetError as exc:
            raise SystemExit(f"assets file: {exc}")
    seen, warnings = _load_report(args)
    result = eng.enrich(list(seen), seen_in=seen, as_of=args.as_of, offline=args.offline,
                        refresh=args.refresh, progress=_progress)
    all_warnings = warnings + result.warnings
    records = [r for r in result.records if r.priority <= args.max_priority]
    _print_warnings(all_warnings)
    _render(records, all_warnings, args.format, args.output, args.as_of)
    return _gate(records, args.fail_on)


def cmd_history(args) -> int:
    eng = _engine(args)
    cve = normalize_cve(args.cve)
    if not cve:
        raise SystemExit("not a CVE id")
    series = eng.history(cve, days=args.days, offline=args.offline)
    _print_warnings(eng.warnings)
    if not series:
        print("no EPSS history cached for this CVE")
        return EXIT_OK
    print(f"{'date':<12}{'EPSS':>8}{'percentile':>12}")
    for day, epss, pct in series:
        print(f"{day:<12}{epss:8.4f}{pct:12.4f}")
    return EXIT_OK


def cmd_distribution(args) -> int:
    eng = _engine(args)
    data = eng.distribution(args.mark, buckets=args.buckets)
    if not data["available"]:
        print(data["reason"])
        return EXIT_ERROR
    counts = data["counts"]
    top = max(counts) or 1
    width = 1.0 / data["buckets"]
    print(f"EPSS distribution for {data['date']} ({data['total']} CVEs)")
    for i, n in enumerate(counts):
        lo = i * width
        bar = "#" * max(0, round(40 * n / top)) if n else ""
        print(f"{lo:5.2f}-{lo + width:5.2f} {n:8d} {bar}")
    if "marker" in data:
        m = data["marker"]
        print(f"\n{m['cve']} EPSS {m['epss']:.4f}, above {m['percentile_in_file'] * 100:.1f}% of CVEs in the file")
    return EXIT_OK


def cmd_changes(args) -> int:
    eng = _engine(args)
    if args.scan_a and args.scan_b:
        seen_a, w1 = collect([args.scan_a])
        seen_b, w2 = collect([args.scan_b])
        before = eng.enrich(list(seen_a), seen_in=seen_a, offline=args.offline, progress=_progress).records
        after = eng.enrich(list(seen_b), seen_in=seen_b, offline=args.offline, progress=_progress).records
        changes = eng.explain_changes(before, after)
        _print_warnings(w1 + w2)
    elif args.report and args.date_from and args.date_to:
        seen, w = collect([args.report])
        changes, warnings = eng.replay_changes(list(seen), args.date_from, args.date_to, seen, args.offline)
        _print_warnings(w + warnings)
    else:
        raise SystemExit("use --scan-a A --scan-b B, or --report FILE --from DATE --to DATE")
    if args.format == "json":
        print(to_json([c.to_dict() for c in changes]))
        return EXIT_OK
    if not changes:
        print("no changes")
        return EXIT_OK
    for c in changes:
        before = "-" if c.before is None else str(c.before)
        after = "-" if c.after is None else str(c.after)
        print(f"{c.cve}  {before} -> {after}  [{c.direction}]  " + "; ".join(c.reasons))
    return EXIT_OK


def cmd_decide(args) -> int:
    eng = _engine(args)
    status = "fix" if args.fixed else ("postpone" if args.postpone else "accept")
    row = eng.decide(args.cve, status, note=args.note or "", until=args.until, offline=args.offline)
    print(f"recorded {row['status']} for {row['cve']} at priority {row['snap_priority']}")
    return EXIT_OK


def cmd_decisions(args) -> int:
    eng = _engine(args)
    items = eng.review_decisions(offline=args.offline)
    _print_warnings(eng.warnings)
    if args.flagged:
        items = [i for i in items if i["flagged"]]
    if args.format == "json":
        print(to_json(items))
        return EXIT_OK
    if not items:
        print("no decisions recorded" if not args.flagged else "no flagged decisions")
        return EXIT_OK
    for i in items:
        flag = "FLAG " if i["flagged"] else "     "
        print(f"{flag}{i['cve']:<20}{i['status']:<10} priority {i['priority_then']} -> {i['priority_now']}  {i['note']}")
        for f in i["flags"]:
            print(f"      - {f}")
    return EXIT_OK


def cmd_config(args) -> int:
    folder = Path(args.data_dir) if args.data_dir else default_data_dir()
    path = settings_path(args.data_dir)
    settings = load_settings(folder)  # creates config.json with defaults on first use
    print(f"config file: {path}")
    print(f"log file:    {folder / 'epss-desk.log'}")
    print(json.dumps(settings, indent=2))
    return EXIT_OK


def cmd_validate(args) -> int:
    from .core.validate import to_markdown
    eng = _engine(args)
    report = eng.validate(snapshots=args.snapshots, horizon_days=args.horizon, progress=_progress)
    if args.format == "json":
        text = to_json(report)
    else:
        text = to_markdown(report)
    _write_or_print(text, args.output)
    return EXIT_OK


def cmd_bundle(args) -> int:
    eng = _engine(args)
    if args.action == "export":
        manifest = export_bundle(eng.cache, args.file)
        print(f"wrote {args.file}: {manifest['counts']}")
        if not any(manifest["counts"].values()):
            print("note: the cache is empty, so the bundle has no data. Run 'update' first.", file=sys.stderr)
    else:
        result = import_bundle(eng.cache, args.file)
        print(f"imported {args.file}: {result['written']}")
    return EXIT_OK


def cmd_serve_mcp(args) -> int:
    from .mcp import serve
    serve(_engine(args))
    return EXIT_OK


def cmd_gui(args) -> int:
    from .gui.app import run
    return run(getattr(args, "data_dir", None))


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="epss-desk", description="Rank vulnerabilities by EPSS, CISA KEV and CVSS.")
    p.add_argument("--version", action="version", version=f"EPSS Desk {__version__}")
    p.add_argument("--data-dir", help="data folder for the cache, config.json and log (default: per-user folder, or EPSS_DESK_HOME)")
    sub = p.add_subparsers(dest="command")

    up = sub.add_parser("update", help="download the daily EPSS file and the KEV list")
    up.add_argument("--force", action="store_true", help="download even if the cache is fresh")
    up.set_defaults(func=cmd_update)

    lk = sub.add_parser("lookup", help="score one or more CVE ids")
    lk.add_argument("cves", nargs="+")
    lk.add_argument("--as-of", help="replay EPSS and KEV to this date (YYYY-MM-DD)")
    lk.add_argument("--offline", action="store_true", help="use cached data only")
    lk.add_argument("--format", choices=["text", "json"], default="text")
    lk.add_argument("-o", "--output")
    lk.set_defaults(func=cmd_lookup)

    rk = sub.add_parser("rank", help="import report(s) and rank every CVE in them")
    rk.add_argument("files", nargs="*", help="report files (CSV, JSON, XML, Nessus, OpenVAS, Nmap, Nuclei, SBOM), or '-' for standard input")
    rk.add_argument("--text", action="append", help="CVE text to include (repeatable)")
    rk.add_argument("--as-of", help="replay the ranking to this date (YYYY-MM-DD)")
    rk.add_argument("--offline", action="store_true")
    rk.add_argument("--refresh", action="store_true", help="re-fetch CVSS records even if cached")
    rk.add_argument("--assets", metavar="FILE",
                    help="asset list CSV (name, internet_facing, owner) for the reason text; "
                         "default: assets.csv in the data folder if present. Does not change priorities")
    rk.add_argument("--max-priority", type=int, default=5, choices=range(1, 6), help="keep only this priority or higher")
    rk.add_argument("--fail-on", type=int, choices=range(1, 6), metavar="N",
                    help="exit with code 3 if any CVE is at priority N or higher (for CI pipelines)")
    rk.add_argument("--format", choices=["table", "json", "csv", "html", "sarif", "tickets"], default="table")
    rk.add_argument("-o", "--output", help="write .csv, .json, .html, .sarif or .tickets.csv instead of printing")
    rk.set_defaults(func=cmd_rank)

    hs = sub.add_parser("history", help="EPSS score history for one CVE")
    hs.add_argument("cve")
    hs.add_argument("--days", type=int, default=30)
    hs.add_argument("--offline", action="store_true")
    hs.set_defaults(func=cmd_history)

    ds = sub.add_parser("distribution", help="EPSS score distribution in the current file")
    ds.add_argument("--mark", help="show where this CVE sits")
    ds.add_argument("--buckets", type=int, default=20)
    ds.set_defaults(func=cmd_distribution)

    ch = sub.add_parser("changes", help="what moved between two dates or two scans, and why")
    ch.add_argument("--report", help="report file for a date replay")
    ch.add_argument("--from", dest="date_from", help="earlier date (YYYY-MM-DD)")
    ch.add_argument("--to", dest="date_to", help="later date (YYYY-MM-DD)")
    ch.add_argument("--scan-a", help="earlier scan file")
    ch.add_argument("--scan-b", help="later scan file")
    ch.add_argument("--offline", action="store_true")
    ch.add_argument("--format", choices=["text", "json"], default="text")
    ch.set_defaults(func=cmd_changes)

    dc = sub.add_parser("decide", help="record that you accepted, postponed or fixed a CVE")
    dc.add_argument("cve")
    group = dc.add_mutually_exclusive_group(required=True)
    group.add_argument("--accept", action="store_true")
    group.add_argument("--postpone", action="store_true")
    group.add_argument("--fixed", action="store_true")
    dc.add_argument("--note", default="")
    dc.add_argument("--until", help="for --postpone: review date (YYYY-MM-DD)")
    dc.add_argument("--offline", action="store_true")
    dc.set_defaults(func=cmd_decide)

    dl = sub.add_parser("decisions", help="list decisions and flag ones whose evidence has changed")
    dl.add_argument("--flagged", action="store_true")
    dl.add_argument("--format", choices=["text", "json"], default="text")
    dl.add_argument("--offline", action="store_true")
    dl.set_defaults(func=cmd_decisions)

    vd = sub.add_parser("validate", help="back-test the EPSS rules: did high scores come before KEV listings?")
    vd.add_argument("--snapshots", type=int, default=6, help="how many monthly snapshot dates to test (default 6)")
    vd.add_argument("--horizon", type=int, default=30, help="days after a snapshot to look for a KEV listing (default 30)")
    vd.add_argument("--format", choices=["markdown", "json"], default="markdown")
    vd.add_argument("-o", "--output", help="write the report to a file")
    vd.set_defaults(func=cmd_validate)

    bd = sub.add_parser("bundle", help="export or import the cached feeds for a machine with no internet")
    bd.add_argument("action", choices=["export", "import"])
    bd.add_argument("file", help="bundle file (.zip)")
    bd.set_defaults(func=cmd_bundle)

    cf = sub.add_parser("config", help="show the settings in use, and where config.json and the log are")
    cf.set_defaults(func=cmd_config)

    sm = sub.add_parser("serve-mcp", help="run the read-only MCP server on stdin/stdout")
    sm.set_defaults(func=cmd_serve_mcp)

    gu = sub.add_parser("gui", help="open the window")
    gu.set_defaults(func=cmd_gui)
    return p


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    folder = Path(args.data_dir) if getattr(args, "data_dir", None) else default_data_dir()
    level = "INFO"
    try:
        level = load_settings(folder)["logging"]["level"]
    except ConfigError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except OSError:
        pass
    setup_logging(folder, level, console=True)
    if not getattr(args, "func", None):
        return cmd_gui(args)
    try:
        return args.func(args)
    except Cancelled:
        print("cancelled", file=sys.stderr)
        return EXIT_CANCELLED
    except KeyboardInterrupt:
        print("cancelled", file=sys.stderr)
        return EXIT_CANCELLED
    except (ImportFailed, SourceError, ConfigError, BundleError, ValueError, OSError) as exc:
        log.error("command failed: %s", exc)
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
