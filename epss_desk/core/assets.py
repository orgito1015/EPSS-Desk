"""Asset list: optional exposure and owner notes for the hosts and images in your scans.

The list changes the reason text only. It never changes a priority, a sort order or the
exit code of `rank --fail-on`, until the priority rules are validated for it.

File format: CSV with a header row.
  name             required: host name, IP address or image name, as it appears in the scan
  internet_facing  optional: yes or no (blank means unknown)
  owner            optional: a team or person

A finding matches an asset when the asset name is one whole token in a location string the
importer recorded (for example "db01:443 ..." or "https://db01.example.com/..."). Matching is
text-based and case-insensitive. A host that a report does not name cannot match.
"""

from __future__ import annotations

import csv
import io
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Optional

ASSETS_FILE = "assets.csv"
MAX_BYTES = 1_000_000
MAX_ROWS = 10_000

_YES = {"yes", "y", "true", "1"}
_NO = {"no", "n", "false", "0"}
_TOKEN_SPLIT = re.compile(r"[\s:/()\[\],;@=\"']+")


class AssetError(ValueError):
    """The assets file is not usable. The message says what to fix."""


@dataclass(frozen=True)
class Asset:
    name: str
    internet_facing: Optional[bool] = None
    owner: str = ""

    def describe(self) -> str:
        parts: list[str] = []
        if self.internet_facing is True:
            parts.append("internet-facing")
        elif self.internet_facing is False:
            parts.append("internal only")
        if self.owner:
            parts.append(f"owner {self.owner}")
        return f"asset {self.name}" + (f" ({', '.join(parts)})" if parts else "")


def parse_assets(text: str, source: str = "assets") -> dict[str, Asset]:
    """Parse the CSV text. Returns assets keyed by lower-case name."""
    reader = csv.DictReader(io.StringIO(text))
    fields = {(f or "").strip().lower(): f for f in (reader.fieldnames or [])}
    if "name" not in fields:
        raise AssetError(f"{source}: the first line must be a header with a 'name' column")
    assets: dict[str, Asset] = {}
    for count, row in enumerate(reader, start=1):
        if count > MAX_ROWS:
            raise AssetError(f"{source}: more than {MAX_ROWS} rows")
        lineno = count + 1
        name = (row.get(fields["name"]) or "").strip()
        if not name:
            continue
        key = name.lower()
        if key in assets:
            raise AssetError(f"{source}: line {lineno}: duplicate asset {name!r}")
        exposure = (row.get(fields["internet_facing"]) or "").strip().lower() if "internet_facing" in fields else ""
        if exposure in _YES:
            facing: Optional[bool] = True
        elif exposure in _NO:
            facing = False
        elif exposure == "":
            facing = None
        else:
            raise AssetError(f"{source}: line {lineno}: internet_facing must be yes or no, got {exposure!r}")
        owner = (row.get(fields["owner"]) or "").strip() if "owner" in fields else ""
        assets[key] = Asset(name=name, internet_facing=facing, owner=owner)
    return assets


def load_assets(path: Path | str) -> dict[str, Asset]:
    """Read and parse an assets file. Raises AssetError if it cannot be used."""
    target = Path(path)
    try:
        size = target.stat().st_size
    except OSError as exc:
        raise AssetError(f"cannot read {target}: {exc}") from exc
    if size > MAX_BYTES:
        raise AssetError(f"{target} is larger than {MAX_BYTES // 1_000_000} MB")
    try:
        text = target.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as exc:
        raise AssetError(f"cannot read {target} as UTF-8 text: {exc}") from exc
    return parse_assets(text, source=str(target))


def match_assets(where: Iterable[str], assets: dict[str, Asset]) -> list[Asset]:
    """Assets named in any of the location strings, in the order first found."""
    if not assets:
        return []
    found: dict[str, Asset] = {}
    for place in where:
        for token in _TOKEN_SPLIT.split(place.lower()):
            asset = assets.get(token)
            if asset is not None:
                found.setdefault(asset.name.lower(), asset)
    return list(found.values())
