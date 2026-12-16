"""What the DNS, HTTP and TLS views show, built from the completed runs."""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from typing import Any

from netforensics.core.correlation import latest_completed
from netforensics.core.filters import RecordFilter, parse_address
from netforensics.storage.database import Database
from netforensics.storage.repositories.protocol_repository import (
    ProtocolRecord,
    ProtocolRepository,
)
from netforensics.storage.repositories.run_repository import RunRepository

_RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}
_TLS_VERSIONS = {
    "0x0300": "SSLv3",
    "0x0301": "TLS 1.0",
    "0x0302": "TLS 1.1",
    "0x0303": "TLS 1.2",
    "0x0304": "TLS 1.3",
}
_TLS_KINDS = {
    "tls_client_hello": "ClientHello",
    "tls_server_hello": "ServerHello",
    "tls_session": "session",
    "certificate": "certificate",
}
_TLS_COLUMNS = (
    "Kind",
    "Server name",
    "Version",
    "Cipher",
    "Certificate subject",
    "Issuer",
    "Valid until",
)

Details = Mapping[str, Any]
Cells = Callable[[ProtocolRecord, Details], list[str]]


def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, list):
        return ", ".join(map(str, value))
    return str(value)


def _rcode(value: Any) -> str:
    """TShark reports the number, Zeek the name."""
    text = _text(value)
    return _RCODES.get(int(text), text) if text.isdigit() else text


def _dns_cells(record: ProtocolRecord, d: Details) -> list[str]:
    kind = {"dns_query": "query", "dns_response": "response"}.get(record.event_type, "lookup")
    return [
        kind,
        _text(d.get("name")),
        _text(d.get("type")),
        _rcode(d.get("rcode")),
        _text(d.get("answers")),
    ]


def _http_cells(record: ProtocolRecord, d: Details) -> list[str]:
    method = "response" if record.event_type == "http_response" else _text(d.get("method"))
    return [
        method,
        _text(d.get("host")),
        _text(d.get("uri")),
        _text(d.get("status")),
        _text(d.get("user_agent")),
    ]


def _tls_cells(record: ProtocolRecord, d: Details) -> list[str]:
    certificate = d.get("certificate") or d
    legacy = d.get("legacy_version")
    return [
        _TLS_KINDS.get(record.event_type, record.event_type),
        _text(d.get("server_name")),
        _text(d.get("version")) or _TLS_VERSIONS.get(str(legacy), _text(legacy)),
        _text(d.get("cipher")),
        _text(certificate.get("subject")),
        _text(certificate.get("issuer")),
        _text(certificate.get("not_valid_after")),
    ]


@dataclass(frozen=True, slots=True)
class Summary:
    title: str
    zeek: tuple[str, str]
    """``(event type, detail key)`` used when Zeek has a complete run."""
    tshark: tuple[str, str] | None
    """The same for TShark alone; ``None`` if TShark does not report it."""


@dataclass(frozen=True, slots=True)
class Protocol:
    title: str
    subtitle: str
    event_types: tuple[str, ...]
    columns: tuple[str, ...]
    cells: Cells
    search_label: str
    summaries: tuple[Summary, ...]


_MERGE_NOTE = (
    " A Zeek record linked exact or strong to a TShark event is shown on that event's row."
)

PROTOCOLS: dict[str, Protocol] = {
    "dns": Protocol(
        "DNS Analysis",
        "DNS queries, responses and lookups." + _MERGE_NOTE,
        ("dns_query", "dns_response", "dns_transaction"),
        ("Kind", "Name", "Type", "Result", "Answers"),
        _dns_cells,
        "Name contains",
        (
            Summary("Most queried names", ("dns_transaction", "name"), ("dns_query", "name")),
            Summary("Results", ("dns_transaction", "rcode"), ("dns_response", "rcode")),
        ),
    ),
    "http": Protocol(
        "HTTP Analysis",
        "HTTP request and response metadata; URL parameter values are masked." + _MERGE_NOTE,
        ("http_request", "http_response", "http_transaction"),
        ("Method", "Host", "URI", "Status", "User agent"),
        _http_cells,
        "Host or URI contains",
        (
            Summary("Most contacted hosts", ("http_transaction", "host"), ("http_request", "host")),
            Summary("Status codes", ("http_transaction", "status"), ("http_response", "status")),
        ),
    ),
    "tls": Protocol(
        "TLS Analysis",
        "TLS handshakes and certificates; traffic is not decrypted. TShark reports the "
        "handshake's legacy version, which reads TLS 1.2 for TLS 1.3." + _MERGE_NOTE,
        ("tls_client_hello", "tls_server_hello", "tls_session", "certificate"),
        _TLS_COLUMNS,
        _tls_cells,
        "Name or subject contains",
        (
            Summary(
                "Most requested server names",
                ("tls_session", "server_name"),
                ("tls_client_hello", "server_name"),
            ),
            Summary("Negotiated versions", ("tls_session", "version"), None),
        ),
    ),
}


@dataclass(frozen=True, slots=True)
class ProtocolRow:
    record: ProtocolRecord
    cells: list[str]
    seen_by: str


@dataclass(frozen=True, slots=True)
class ProtocolPage:
    rows: list[ProtocolRow]
    total: int
    engines: tuple[str, ...]
    summaries: list[str]


def _details(record: ProtocolRecord, certificates: Mapping[str, str]) -> dict[str, Any]:
    details = json.loads(record.details_json)
    if record.zeek_json:
        # Zeek adds what the single frame does not carry; the frame's values win.
        details = {**json.loads(record.zeek_json), **details}
    for fingerprint in details.get("cert_fingerprints") or []:
        if fingerprint in certificates:
            details["certificate"] = json.loads(certificates[fingerprint])
            break  # the first of the chain is the server's own certificate
    return details


def capture_summaries(
    repository: ProtocolRepository, spec: Protocol, runs: Mapping[str, str]
) -> list[str]:
    """Counts over the whole capture, each from one engine so nothing counts twice.

    Zeek is preferred; TShark is used when Zeek has nothing to count.
    """
    lines = []
    for summary in spec.summaries:
        sources = (("zeek", "Zeek", summary.zeek), ("tshark", "TShark", summary.tshark))
        for engine, name, source in sources:
            if engine not in runs or source is None:
                continue
            values = repository.top_values(runs[engine], *source)
            if source[1] == "rcode":
                values = [(_rcode(value), count) for value, count in values]
            if values:
                listed = "  ·  ".join(f"{value} ({count:,})" for value, count in values)
                lines.append(f"{summary.title} (whole capture, from {name}): {listed}")
                break
    return lines


class ProtocolService:
    def __init__(self, database: Database) -> None:
        self._database = database

    def page(
        self, evidence_id: str, protocol: str, filters: RecordFilter, offset: int, limit: int
    ) -> ProtocolPage:
        spec = PROTOCOLS[protocol]
        filters = replace(filters, ip=parse_address(filters.ip or ""))
        with self._database.connection() as conn:
            latest = latest_completed(RunRepository(conn).list_for_evidence(evidence_id))
            runs = {engine: run.run_id for engine, run in sorted(latest.items())}
            repository = ProtocolRepository(conn)
            certificates = (
                repository.certificates(runs["zeek"])
                if protocol == "tls" and "zeek" in runs
                else {}
            )
            rows = []
            for record in repository.page(runs, spec.event_types, filters, offset, limit):
                if record.zeek_json:
                    seen_by = "TShark + Zeek"
                else:
                    seen_by = "TShark" if record.source_engine == "tshark" else "Zeek"
                cells = spec.cells(record, _details(record, certificates))
                rows.append(ProtocolRow(record, cells, seen_by))
            return ProtocolPage(
                rows,
                repository.count(runs, spec.event_types, filters),
                tuple(runs),
                capture_summaries(repository, spec, runs),
            )
