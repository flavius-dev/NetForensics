"""What rules read and what they report."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True, slots=True)
class Conn:
    connection_id: int
    ts_ns: int
    src_ip: str
    src_port: int | None
    dst_ip: str
    dst_port: int | None
    protocol: str
    conn_state: str | None = None
    orig_bytes: int | None = None


@dataclass(frozen=True, slots=True)
class DnsQuery:
    event_id: str
    ts_ns: int
    src_ip: str
    name: str
    qtype: str = ""
    """Record type asked for, such as ``A`` or ``HTTPS``; empty if unknown."""


@dataclass(frozen=True, slots=True)
class Detection:
    """One indicator about one subject. It is never a verdict."""

    subject: str
    """Stable text identifying what the finding is about, for its ID."""
    title: str
    explanation: str
    ts_first_ns: int
    ts_last_ns: int
    evidence: tuple[str | int, ...]
    """Connection IDs (int) or event IDs (str), oldest first, all of them."""
    src_ip: str | None = None
    dst_ip: str | None = None
    protocol: str | None = None
    observed: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class Rule:
    rule_id: str
    version: str
    name: str
    description: str
    severity: str
    confidence: float
    """A fixed judgement about the rule, not a computed probability."""
    limitations: str
    needs: str
    """``connections`` (Zeek) or ``dns`` (TShark, or Zeek without it)."""
