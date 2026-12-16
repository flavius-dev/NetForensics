"""Configurable detection thresholds (``"detection"`` in ``settings.json``).

The defaults are heuristics that have not been validated on real traffic.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field, fields
from typing import Any


@dataclass(frozen=True, slots=True)
class RepeatedAttempts:
    min_attempts: int = 10
    window_s: int = 60


@dataclass(frozen=True, slots=True)
class PortScan:
    min_ports: int = 20
    min_hosts: int = 20
    window_s: int = 60
    min_failed_ratio: float = 0.7


@dataclass(frozen=True, slots=True)
class DnsActivity:
    min_queries: int = 100
    window_s: int = 60
    min_subdomains: int = 30
    max_label_length: int = 50


@dataclass(frozen=True, slots=True)
class Periodicity:
    min_connections: int = 8
    min_interval_s: int = 5
    max_deviation: float = 0.1
    min_regular_ratio: float = 0.8


@dataclass(frozen=True, slots=True)
class Volume:
    min_connections: int = 500
    window_s: int = 60
    min_bytes: int = 100_000_000


_SECTIONS = {
    "NET-001": "repeated_attempts",
    "NET-002": "port_scan",
    "NET-003": "dns_activity",
    "NET-004": "periodicity",
    "NET-005": "volume",
}


@dataclass(frozen=True, slots=True)
class DetectionThresholds:
    repeated_attempts: RepeatedAttempts = field(default_factory=RepeatedAttempts)
    port_scan: PortScan = field(default_factory=PortScan)
    dns_activity: DnsActivity = field(default_factory=DnsActivity)
    periodicity: Periodicity = field(default_factory=Periodicity)
    volume: Volume = field(default_factory=Volume)

    def for_rule(self, rule_id: str) -> dict[str, Any]:
        return asdict(getattr(self, _SECTIONS[rule_id]))


def parse_thresholds(value: Any) -> DetectionThresholds:
    """Build thresholds from ``{"NET-001": {"min_attempts": 20}, ...}``.

    Raises ``ValueError`` for anything unknown or out of range: a mistyped
    threshold must not be silently replaced by the default.
    """
    if not isinstance(value, dict):
        raise ValueError("must be an object keyed by rule ID")
    defaults = DetectionThresholds()
    sections: dict[str, Any] = {}
    for rule_id, overrides in value.items():
        if rule_id not in _SECTIONS:
            raise ValueError(f"unknown rule {rule_id!r}")
        if not isinstance(overrides, dict):
            raise ValueError(f"{rule_id} must be an object")
        section = getattr(defaults, _SECTIONS[rule_id])
        known = {f.name: getattr(section, f.name) for f in fields(section)}
        for name, number in overrides.items():
            if name not in known:
                raise ValueError(f"unknown threshold {rule_id}.{name}")
            is_ratio = isinstance(known[name], float)
            valid_type = (int, float) if is_ratio else int
            if isinstance(number, bool) or not isinstance(number, valid_type) or not number > 0:
                kind = "number" if is_ratio else "whole number"
                raise ValueError(f"{rule_id}.{name} must be a positive {kind}")
            if (name.endswith("_ratio") or name == "max_deviation") and number > 1:
                raise ValueError(f"{rule_id}.{name} must be at most 1")
        sections[_SECTIONS[rule_id]] = type(section)(**{**known, **overrides})
    return DetectionThresholds(**sections)
