"""Load runtime configuration and packaged defaults."""

from __future__ import annotations

from dataclasses import dataclass, field
from importlib.resources import files
from pathlib import Path
from typing import Any

import yaml


@dataclass
class BruteForceConfig:
    threshold: int = 5
    window_seconds: int = 300


@dataclass
class BlocklistConfig:
    min_severity: str = "high"


@dataclass
class AppConfig:
    syslog_year: int = 2026
    decode_rounds: int = 3
    correlation_window_seconds: int = 300
    ssh_brute_force: BruteForceConfig = field(default_factory=BruteForceConfig)
    allowlist: list[str] = field(default_factory=list)
    blocklist: BlocklistConfig = field(default_factory=BlocklistConfig)
    disabled_rules: list[str] = field(default_factory=list)
    rules_dir: Path | None = None


def _as_dict(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return value
    return {}


def load_yaml(path: Path) -> dict[str, Any]:
    with path.open(encoding="utf-8") as handle:
        loaded = yaml.safe_load(handle) or {}
    if not isinstance(loaded, dict):
        raise ValueError(f"Configuration file must be a mapping: {path}")
    return loaded


def default_config_path() -> Path:
    return Path(str(files("argus").joinpath("data/default.yaml")))


def default_rules_dir() -> Path:
    return Path(str(files("argus").joinpath("data/rules")))


def config_from_mapping(data: dict[str, Any]) -> AppConfig:
    brute = _as_dict(data.get("ssh_brute_force"))
    blocklist = _as_dict(data.get("blocklist"))
    correlation = _as_dict(data.get("correlation"))
    allowlist = data.get("allowlist") or []
    disabled = data.get("disabled_rules") or []
    if not isinstance(allowlist, list) or not isinstance(disabled, list):
        raise ValueError("allowlist and disabled_rules must be lists")
    return AppConfig(
        syslog_year=int(data.get("syslog_year", 2026)),
        decode_rounds=int(data.get("decode_rounds", 3)),
        correlation_window_seconds=int(correlation.get("window_seconds", 300)),
        ssh_brute_force=BruteForceConfig(
            threshold=int(brute.get("threshold", 5)),
            window_seconds=int(brute.get("window_seconds", 300)),
        ),
        allowlist=[str(item) for item in allowlist],
        blocklist=BlocklistConfig(min_severity=str(blocklist.get("min_severity", "high"))),
        disabled_rules=[str(item) for item in disabled],
    )


def load_config(path: Path | None = None) -> AppConfig:
    config_path = path if path is not None else default_config_path()
    return config_from_mapping(load_yaml(config_path))
