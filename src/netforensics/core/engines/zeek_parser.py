"""Turn Zeek JSON logs into connections and protocol events.

Only the fields named here are kept. In particular user names, passwords,
authorization data and cookies are never read: Zeek's ``username`` can contain
a whole ``Authorization`` header. URL secrets are masked.

Zeek records summarize connections or transactions, so no frame number is
attributed to any of them.
"""

from __future__ import annotations

import ipaddress
import json
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

from netforensics.core.engines.redaction import redact_url
from netforensics.core.engines.values import clean_text, epoch_to_ns
from netforensics.core.errors import ToolError
from netforensics.core.models import Connection, Event

_MAX_LIST = 50

Record = dict[str, Any]
ConnectionLookup = Callable[[str | None], int | None]


def read_log(log_dir: Path, name: str) -> Iterator[Record]:
    """Records of ``<name>.log``; numbers with decimals stay exact text."""
    path = log_dir / f"{name}.log"
    if not path.is_file():
        return
    with path.open("r", encoding="utf-8", errors="replace") as stream:
        for line in stream:
            if not line.strip():
                continue
            try:
                record = json.loads(line, parse_float=str)
                if not isinstance(record, dict):
                    raise ValueError("not an object")
            except ValueError as exc:
                raise ToolError(f"Zeek's {name}.log cannot be parsed.") from exc
            yield record


def _text(record: Record, key: str) -> str | None:
    value = record.get(key)
    return None if value is None else clean_text(str(value))


def _url(record: Record, key: str) -> str | None:
    value = record.get(key)
    return None if value is None else clean_text(redact_url(str(value)))


def _integer(record: Record, key: str) -> int | None:
    value = record.get(key)
    return value if type(value) is int and 0 <= value < 2**63 else None


def _number(record: Record, key: str) -> float | None:
    try:
        value = float(record[key])
    except (KeyError, TypeError, ValueError):
        return None
    return value if 0 <= value < float("inf") else None


def _texts(record: Record, key: str) -> list[str] | None:
    value = record.get(key)
    if not isinstance(value, list):
        return None
    return [clean_text(str(item)) for item in value[:_MAX_LIST]]


def _address(record: Record, key: str) -> str | None:
    try:
        return str(ipaddress.ip_address(record[key]))
    except (KeyError, ValueError):
        return None


def _timestamp(record: Record) -> tuple[int, str]:
    original = record.get("ts")
    if original is None:
        raise ToolError("A Zeek record lacks a timestamp.")
    return epoch_to_ns(str(original)), str(original)


def _port(record: Record, key: str) -> int | None:
    value = _integer(record, key)
    return value if value is not None and value <= 65535 else None


def _endpoints(record: Record) -> tuple[str | None, str | None, int | None, int | None]:
    src, dst = _address(record, "id.orig_h"), _address(record, "id.resp_h")
    # For ICMP, Zeek puts the message type and code where the ports go.
    if record.get("proto") == "icmp":
        return src, dst, None, None
    return src, dst, _port(record, "id.orig_p"), _port(record, "id.resp_p")


def parse_connection(record: Record) -> Connection:
    src, dst, sport, dport = _endpoints(record)
    ts_ns, _ = _timestamp(record)
    return Connection(
        zeek_uid=_text(record, "uid"),
        ts_start_ns=ts_ns,
        duration_s=_number(record, "duration"),
        src_ip=src,
        src_port=sport,
        dst_ip=dst,
        dst_port=dport,
        protocol=_text(record, "proto"),
        service=_text(record, "service"),
        conn_state=_text(record, "conn_state"),
        orig_bytes=_integer(record, "orig_bytes"),
        resp_bytes=_integer(record, "resp_bytes"),
        orig_packets=_integer(record, "orig_pkts"),
        resp_packets=_integer(record, "resp_pkts"),
    )


def _dns(record: Record) -> tuple[str, dict[str, Any]]:
    details = {
        "name": _text(record, "query"),
        "txid": _integer(record, "trans_id"),
        "type": _text(record, "qtype_name"),
        "rcode": _text(record, "rcode_name"),
        "answers": _texts(record, "answers"),
    }
    return f"DNS {details['type'] or ''} {details['name'] or ''}", details


def _http(record: Record) -> tuple[str, dict[str, Any]]:
    details = {
        "method": _text(record, "method"),
        "host": _url(record, "host"),
        "uri": _url(record, "uri"),
        "referrer": _url(record, "referrer"),
        "user_agent": _text(record, "user_agent"),
        "status": _integer(record, "status_code"),
        "request_bytes": _integer(record, "request_body_len"),
        "response_bytes": _integer(record, "response_body_len"),
    }
    text = f"HTTP {details['method'] or ''} {details['host'] or ''} {details['uri'] or ''}"
    return text, details


def _ssl(record: Record) -> tuple[str, dict[str, Any]]:
    details = {
        "server_name": _text(record, "server_name"),
        "version": _text(record, "version"),
        "cipher": _text(record, "cipher"),
        "established": record.get("established"),
        "resumed": record.get("resumed"),
        "cert_fingerprints": _texts(record, "cert_chain_fps"),
    }
    return f"TLS {details['version'] or ''} {details['server_name'] or ''}", details


def _x509(record: Record) -> tuple[str, dict[str, Any]]:
    details = {
        "fingerprint": _text(record, "fingerprint"),
        "subject": _text(record, "certificate.subject"),
        "issuer": _text(record, "certificate.issuer"),
        "not_valid_before": _text(record, "certificate.not_valid_before"),
        "not_valid_after": _text(record, "certificate.not_valid_after"),
        "dns_names": _texts(record, "san.dns"),
    }
    return f"Certificate {details['subject'] or ''}", details


def _files(record: Record) -> tuple[str, dict[str, Any]]:
    details = {
        "fuid": _text(record, "fuid"),
        "source": _text(record, "source"),
        "mime_type": _text(record, "mime_type"),
        "filename": _text(record, "filename"),
        "seen_bytes": _integer(record, "seen_bytes"),
    }
    text = f"File via {details['source'] or '?'} {details['mime_type'] or ''}"
    return text, details


def _notice(record: Record) -> tuple[str, dict[str, Any]]:
    details = {
        "note": _text(record, "note"),
        "message": _url(record, "msg"),
    }
    return f"Zeek notice {details['note'] or ''}: {details['message'] or ''}", details


# log name -> (event type, protocol, converter)
EVENT_LOGS: dict[str, tuple[str, str | None, Callable[[Record], tuple[str, dict[str, Any]]]]] = {
    "dns": ("dns_transaction", "DNS", _dns),
    "http": ("http_transaction", "HTTP", _http),
    "ssl": ("tls_session", "TLS", _ssl),
    "x509": ("certificate", "TLS", _x509),
    "files": ("file_transfer", None, _files),
    "notice": ("zeek_notice", None, _notice),
}


def parse_events(log_dir: Path, connection_of: ConnectionLookup) -> Iterator[Event]:
    for name, (event_type, protocol, convert) in EVENT_LOGS.items():
        for record in read_log(log_dir, name):
            description, details = convert(record)
            ts_ns, original = _timestamp(record)
            src, dst, sport, dport = _endpoints(record)
            yield Event(
                event_type=event_type,
                frame_number=None,
                ts_ns=ts_ns,
                ts_original=original,
                src_ip=src,
                dst_ip=dst,
                src_port=sport,
                dst_port=dport,
                protocol=protocol,
                description=clean_text(" ".join(description.split())),
                details_json=json.dumps(
                    {k: v for k, v in details.items() if v is not None}, ensure_ascii=True
                ),
                connection_id=connection_of(_text(record, "uid")),
            )
