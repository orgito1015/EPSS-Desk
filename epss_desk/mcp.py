"""Read-only MCP server (JSON-RPC 2.0 over stdin/stdout, newline-delimited).

It exposes lookups only: no decision writes and no report files. Network access is limited to
the public feeds listed in core/sources.py. Add it to an MCP client with the command
`python -m epss_desk serve-mcp`.
"""

from __future__ import annotations

import json
import sys
from datetime import date, timedelta
from typing import Any, Callable, Optional, TextIO

from . import __version__
from .core.engine import Engine, sort_key
from .core.models import normalize_cve

PROTOCOL_VERSION = "2024-11-05"
MAX_CVES_PER_CALL = 500

_CVE_LIST = {"type": "array", "items": {"type": "string"}, "maxItems": MAX_CVES_PER_CALL}
_AS_OF = {"type": "string", "description": "Replay EPSS and KEV to this date, YYYY-MM-DD."}
_OFFLINE = {"type": "boolean", "description": "Use cached data only; no network calls.", "default": False}

TOOLS = [
    {
        "name": "lookup_cve",
        "description": "Priority (1 = fix now ... 5 = normal cycle), EPSS, CVSS with its source, and KEV status for CVE ids.",
        "inputSchema": {"type": "object", "properties": {"cves": _CVE_LIST, "as_of": _AS_OF, "offline": _OFFLINE},
                        "required": ["cves"]},
    },
    {
        "name": "rank_cves",
        "description": "Same as lookup_cve, sorted by priority, with a one-line reason per CVE.",
        "inputSchema": {"type": "object", "properties": {"cves": _CVE_LIST, "as_of": _AS_OF, "offline": _OFFLINE},
                        "required": ["cves"]},
    },
    {
        "name": "cve_history",
        "description": "EPSS score and percentile for one CVE over the last N days (up to 90).",
        "inputSchema": {"type": "object", "properties": {"cve": {"type": "string"},
                        "days": {"type": "integer", "minimum": 1, "maximum": 90, "default": 30},
                        "offline": _OFFLINE}, "required": ["cve"]},
    },
    {
        "name": "epss_distribution",
        "description": "Histogram of EPSS scores in the current daily file, optionally with the position of one CVE.",
        "inputSchema": {"type": "object", "properties": {"cve": {"type": "string"},
                        "buckets": {"type": "integer", "minimum": 5, "maximum": 100, "default": 20}}},
    },
    {
        "name": "recent_kev",
        "description": "CISA KEV entries added in the last N days (up to 365).",
        "inputSchema": {"type": "object", "properties": {"days": {"type": "integer", "minimum": 1, "maximum": 365, "default": 30}}},
    },
]


class ToolError(Exception):
    pass


def _cve_list(args: dict) -> list[str]:
    cves = args.get("cves")
    if not isinstance(cves, list) or not cves:
        raise ToolError("cves must be a non-empty list of CVE ids")
    if len(cves) > MAX_CVES_PER_CALL:
        raise ToolError(f"at most {MAX_CVES_PER_CALL} CVE ids per call")
    out = []
    for c in cves:
        cve = normalize_cve(c) if isinstance(c, str) else None
        if cve is None:
            raise ToolError(f"not a CVE id: {c!r}")
        out.append(cve)
    return out


def _records_payload(engine: Engine, cves: list[str], args: dict, sort: bool) -> dict:
    result = engine.enrich(cves, as_of=args.get("as_of"), offline=bool(args.get("offline", False)))
    recs = sorted(result.records, key=sort_key) if sort else result.records
    return {"results": [r.to_dict() for r in recs], "warnings": result.warnings}


def _tool_lookup(engine: Engine, args: dict) -> dict:
    return _records_payload(engine, _cve_list(args), args, sort=False)


def _tool_rank(engine: Engine, args: dict) -> dict:
    return _records_payload(engine, _cve_list(args), args, sort=True)


def _tool_history(engine: Engine, args: dict) -> dict:
    cve = normalize_cve(args.get("cve", ""))
    if cve is None:
        raise ToolError("cve must be a CVE id")
    days = min(max(int(args.get("days", 30)), 1), 90)
    series = engine.history(cve, days=days, offline=bool(args.get("offline", False)))
    return {"cve": cve, "series": [{"date": d, "epss": e, "percentile": p} for d, e, p in series]}


def _tool_distribution(engine: Engine, args: dict) -> dict:
    cve = args.get("cve")
    if cve is not None and normalize_cve(cve) is None:
        raise ToolError("cve must be a CVE id")
    buckets = min(max(int(args.get("buckets", 20)), 5), 100)
    return engine.distribution(cve, buckets=buckets)


def _tool_recent_kev(engine: Engine, args: dict) -> dict:
    days = min(max(int(args.get("days", 30)), 1), 365)
    since = (date.today() - timedelta(days=days)).isoformat()
    rows = engine.cache.kev_recent(since)
    return {"since": since, "count": len(rows),
            "entries": [{"cve": r["cve"], "date_added": r["date_added"], "vendor": r["vendor"],
                         "product": r["product"], "name": r["name"], "ransomware": r["ransomware"]} for r in rows]}


HANDLERS: dict[str, Callable[[Engine, dict], dict]] = {
    "lookup_cve": _tool_lookup,
    "rank_cves": _tool_rank,
    "cve_history": _tool_history,
    "epss_distribution": _tool_distribution,
    "recent_kev": _tool_recent_kev,
}


def call_tool(engine: Engine, name: str, args: dict) -> dict:
    handler = HANDLERS.get(name)
    if handler is None:
        raise ToolError(f"unknown tool {name!r}")
    if not isinstance(args, dict):
        raise ToolError("arguments must be an object")
    return handler(engine, args)


def _response(req_id: Any, result: Any = None, error: Optional[dict] = None) -> dict:
    msg: dict = {"jsonrpc": "2.0", "id": req_id}
    if error is not None:
        msg["error"] = error
    else:
        msg["result"] = result
    return msg


def handle(engine: Engine, msg: dict) -> Optional[dict]:
    method = msg.get("method")
    req_id = msg.get("id")
    if req_id is None:  # notification: no reply
        return None
    if method == "initialize":
        return _response(req_id, {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "epss-desk", "version": __version__},
        })
    if method == "ping":
        return _response(req_id, {})
    if method == "tools/list":
        return _response(req_id, {"tools": TOOLS})
    if method == "tools/call":
        params = msg.get("params") or {}
        try:
            data = call_tool(engine, params.get("name", ""), params.get("arguments") or {})
            text = json.dumps(data, indent=2, ensure_ascii=False, default=str)
            return _response(req_id, {"content": [{"type": "text", "text": text}], "isError": False})
        except ToolError as exc:
            return _response(req_id, {"content": [{"type": "text", "text": str(exc)}], "isError": True})
        except Exception as exc:  # keep the server alive; report the failure to the client
            return _response(req_id, {"content": [{"type": "text", "text": f"internal error: {exc}"}], "isError": True})
    return _response(req_id, error={"code": -32601, "message": f"method not found: {method}"})


def serve(engine: Engine, stdin: TextIO = sys.stdin, stdout: TextIO = sys.stdout) -> None:
    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            reply = _response(None, error={"code": -32700, "message": "parse error"})
        else:
            if not isinstance(msg, dict):
                reply = _response(None, error={"code": -32600, "message": "invalid request"})
            else:
                reply = handle(engine, msg)
        if reply is not None:
            stdout.write(json.dumps(reply, ensure_ascii=False) + "\n")
            stdout.flush()
