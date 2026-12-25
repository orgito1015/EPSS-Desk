"""Settings, read from config.json in the data folder. Missing keys use the defaults below.

The NVD API key is never stored here: it comes from the NVD_API_KEY environment variable.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any, Optional

DEFAULTS: dict[str, Any] = {
    "thresholds": {"epss": 0.1, "cvss": 7.0},
    "decision_flags": {"epss_delta": 0.05, "cvss_delta": 0.1},
    "feeds": {"max_age_hours": 24},
    "records": {"max_age_days": 7},
    "nvd": {"timeout_seconds": 30.0, "interval_with_key_seconds": 0.7, "interval_without_key_seconds": 6.5},
    "logging": {"level": "INFO"},
}

_LEVELS = {"DEBUG", "INFO", "WARNING", "ERROR"}


class ConfigError(ValueError):
    """config.json exists but is not valid. The message says which key is wrong."""


def _check_number(path: str, value: Any, low: float, high: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ConfigError(f"{path} must be a number, got {value!r}")
    if not low <= float(value) <= high:
        raise ConfigError(f"{path} must be between {low} and {high}, got {value}")
    return float(value)


def validate(settings: dict) -> dict:
    s = settings
    _check_number("thresholds.epss", s["thresholds"]["epss"], 0, 1)
    _check_number("thresholds.cvss", s["thresholds"]["cvss"], 0, 10)
    _check_number("decision_flags.epss_delta", s["decision_flags"]["epss_delta"], 0, 1)
    _check_number("decision_flags.cvss_delta", s["decision_flags"]["cvss_delta"], 0, 10)
    _check_number("feeds.max_age_hours", s["feeds"]["max_age_hours"], 1, 24 * 90)
    _check_number("records.max_age_days", s["records"]["max_age_days"], 1, 365)
    _check_number("nvd.timeout_seconds", s["nvd"]["timeout_seconds"], 1, 300)
    _check_number("nvd.interval_with_key_seconds", s["nvd"]["interval_with_key_seconds"], 0, 60)
    _check_number("nvd.interval_without_key_seconds", s["nvd"]["interval_without_key_seconds"], 0, 60)
    level = str(s["logging"]["level"]).upper()
    if level not in _LEVELS:
        raise ConfigError(f"logging.level must be one of {sorted(_LEVELS)}, got {level!r}")
    s["logging"]["level"] = level
    return s


def _merge(base: dict, override: dict, path: str = "") -> dict:
    out = copy.deepcopy(base)
    for key, value in override.items():
        where = f"{path}{key}"
        if key not in base:
            raise ConfigError(f"unknown setting {where!r}")
        if isinstance(base[key], dict):
            if not isinstance(value, dict):
                raise ConfigError(f"{where} must be an object")
            out[key] = _merge(base[key], value, where + ".")
        else:
            out[key] = value
    return out


def load_settings(data_dir: Path | str, create: bool = True) -> dict:
    """Defaults merged with config.json. Creates config.json with the defaults on first use."""
    folder = Path(data_dir)
    path = folder / "config.json"
    if not path.exists():
        if create:
            folder.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(DEFAULTS, indent=2) + "\n", encoding="utf-8")
        return validate(copy.deepcopy(DEFAULTS))
    try:
        user = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ConfigError(f"cannot read {path}: {exc}") from exc
    if not isinstance(user, dict):
        raise ConfigError(f"{path} must contain a JSON object")
    return validate(_merge(DEFAULTS, user))


def settings_path(data_dir: Optional[Path | str]) -> Path:
    from .cache import default_data_dir
    return (Path(data_dir) if data_dir else default_data_dir()) / "config.json"
