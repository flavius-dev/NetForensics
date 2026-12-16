"""Turn TShark ``-T ek`` output lines into packets and protocol events.

Everything here comes from untrusted traffic: values are length-limited,
control characters are made visible and URL secrets are masked.
"""

from __future__ import annotations

import json
import re
from typing import Any

from netforensics.core.engines.redaction import redact_info, redact_url
from netforensics.core.errors import ToolError
from netforensics.core.models import Event, Packet

FIELDS: tuple[str, ...] = (
    "frame.number",
    "frame.time_epoch",
    "frame.len",
    "frame.protocols",
    "ip.src",
    "ip.dst",
    "ipv6.src",
    "ipv6.dst",
    "tcp.srcport",
    "tcp.dstport",
    "tcp.flags",
    "udp.srcport",
    "udp.dstport",
    "_ws.col.protocol",
    "_ws.col.info",
    "dns.qry.name",
    "dns.qry.type",
    "dns.flags.response",
    "dns.flags.rcode",
    "http.request.method",
    "http.host",
    "http.request.uri",
    "http.response.code",
    "tls.handshake.type",
    "tls.handshake.extensions_server_name",
    "tls.handshake.version",
    "icmp.type",
    "icmp.code",
    "icmpv6.type",
    "icmpv6.code",
)

_MAX_TEXT = 2000
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\ud800-\udfff]")
_EPOCH = re.compile(r"(\d{1,10})(?:\.(\d{1,9}))?")
_DNS_TYPES = {"1": "A", "2": "NS", "5": "CNAME", "6": "SOA", "12": "PTR", "15": "MX",
              "16": "TXT", "28": "AAAA", "33": "SRV", "65": "HTTPS", "255": "ANY"}  # fmt: skip
_TLS_HELLOS = {"1": "tls_client_hello", "2": "tls_server_hello"}

Layers = dict[str, list[str]]


def _clean(text: str) -> str:
    if len(text) > _MAX_TEXT:
        text = text[:_MAX_TEXT] + "…[truncated]"
    return _CONTROL.sub(lambda match: f"\\x{ord(match[0]):02x}", text)


def _at(layers: Layers, name: str, index: int = 0) -> str | None:
    values = layers.get(name)
    if not values:
        return None
    return str(values[index] if -len(values) <= index < len(values) else values[-1])


def _integer(text: str | None) -> int | None:
    return int(text) if text is not None and text.isascii() and text.isdigit() else None


def _timestamp_ns(text: str) -> int:
    match = _EPOCH.fullmatch(text)
    if not match:
        raise ToolError(f"Unexpected TShark timestamp: {_clean(text)!r}")
    seconds, fraction = match[1], (match[2] or "").ljust(9, "0")
    return int(seconds) * 1_000_000_000 + int(fraction)


def _endpoints(layers: Layers) -> tuple[str | None, str | None, int | None, int | None]:
    """Addresses and ports belonging to the same (innermost, not quoted) layer.

    ICMP errors quote the offending packet, so anything after the first ICMP
    layer is ignored. With tunnels, the innermost TCP/UDP layer is paired with
    the IP header directly carrying it.
    """
    stack = (_at(layers, "frame_protocols") or "").split(":")
    for i, name in enumerate(stack):
        if name in ("icmp", "icmpv6"):
            stack = stack[: i + 1]
            break
    transport = next((i for i in range(len(stack) - 1, -1, -1) if stack[i] in ("tcp", "udp")), None)
    below = stack if transport is None else stack[:transport]
    family = next((name for name in reversed(below) if name in ("ip", "ipv6")), None)

    src = dst = None
    if family:
        index = below.count(family) - 1
        src, dst = _at(layers, f"{family}_src", index), _at(layers, f"{family}_dst", index)

    sport = dport = None
    if transport is not None and stack[-1] not in ("icmp", "icmpv6"):
        name = stack[transport]
        index = stack[:transport].count(name)
        sport = _integer(_at(layers, f"{name}_srcport", index))
        dport = _integer(_at(layers, f"{name}_dstport", index))
    return src, dst, sport, dport


def parse_line(line: str) -> tuple[Packet, list[Event]] | None:
    """Parse one output line; ``None`` for the index lines of the ek format."""
    try:
        record = json.loads(line)
        if "layers" not in record:
            if "index" in record:
                return None
            raise ValueError("no layers")
        layers: Layers = record["layers"]
    except (ValueError, TypeError) as exc:
        raise ToolError("TShark produced output that cannot be parsed.") from exc

    number = _integer(_at(layers, "frame_number"))
    original = _at(layers, "frame_time_epoch")
    if not number or original is None:
        raise ToolError("TShark output lacks a frame number or timestamp.")
    ts_ns = _timestamp_ns(original)

    src, dst, sport, dport = _endpoints(layers)
    protocol = _clean(_at(layers, "_ws_col_protocol") or "")
    is_http = bool(layers.get("http_request_method") or layers.get("http_response_code"))
    info = _at(layers, "_ws_col_info")
    packet = Packet(
        frame_number=number,
        ts_ns=ts_ns,
        ts_original=original,
        src_ip=src,
        dst_ip=dst,
        src_port=sport,
        dst_port=dport,
        protocol=protocol or None,
        frame_length=_integer(_at(layers, "frame_len")),
        tcp_flags=_at(layers, "tcp_flags", -1),
        info=None if info is None else _clean(redact_info(info, protocol, is_http)),
    )
    return packet, _events(packet, layers)


def _events(packet: Packet, layers: Layers) -> list[Event]:
    events: list[Event] = []
    stack = (_at(layers, "frame_protocols") or "").split(":")
    quoted_by_icmp = any(name in ("icmp", "icmpv6") for name in stack)

    def add(event_type: str, protocol: str, description: str, **details: Any) -> None:
        events.append(
            Event(
                event_type=event_type,
                frame_number=packet.frame_number,
                ts_ns=packet.ts_ns,
                ts_original=packet.ts_original,
                src_ip=packet.src_ip,
                dst_ip=packet.dst_ip,
                src_port=packet.src_port,
                dst_port=packet.dst_port,
                protocol=protocol,
                description=_clean(description),
                details_json=json.dumps(
                    {k: v for k, v in details.items() if v is not None}, ensure_ascii=True
                ),
            )
        )

    if quoted_by_icmp:
        # Protocols quoted inside an ICMP error were not sent by this frame.
        protocol = "ICMPv6" if "icmpv6" in stack else "ICMP"
        prefix = protocol.lower()
        icmp_type, code = _at(layers, f"{prefix}_type"), _at(layers, f"{prefix}_code")
        if icmp_type is not None:
            add(
                "icmp",
                protocol,
                f"{protocol} type {icmp_type} code {code}",
                type=_integer(icmp_type),
                code=_integer(code),
            )
        return events

    _dns_events(layers, add)
    _http_events(layers, add)
    _tls_events(layers, add)
    return events


def _dns_events(layers: Layers, add: Any) -> None:
    names = layers.get("dns_qry_name") or []
    for i, raw in enumerate(names):
        response = _at(layers, "dns_flags_response", i) in ("True", "1", "true")
        name = _clean(str(raw))
        type_number = _at(layers, "dns_qry_type", i)
        qtype = _DNS_TYPES.get(type_number or "", type_number)
        # With several messages in a frame an rcode cannot be attributed reliably.
        rcode = _integer(_at(layers, "dns_flags_rcode")) if response and len(names) == 1 else None
        add(
            "dns_response" if response else "dns_query",
            "DNS",
            f"DNS {'response' if response else 'query'} {qtype or ''} {name}",
            name=name,
            type=qtype,
            rcode=rcode,
        )


def _http_events(layers: Layers, add: Any) -> None:
    for i, method in enumerate(layers.get("http_request_method") or []):
        host = _at(layers, "http_host", i)
        uri = _at(layers, "http_request_uri", i)
        host = None if host is None else _clean(redact_url(host))
        uri = None if uri is None else _clean(redact_url(uri))
        add(
            "http_request",
            "HTTP",
            f"HTTP {method} {host or ''} {uri or ''}",
            method=_clean(str(method)),
            host=host,
            uri=uri,
        )
    # TShark also attaches the matching request's URI to responses. It is not
    # part of the response frame, so it is deliberately not recorded here.
    for code in layers.get("http_response_code") or []:
        add("http_response", "HTTP", f"HTTP response {code}", status=_integer(str(code)))


def _tls_events(layers: Layers, add: Any) -> None:
    for i, handshake in enumerate(layers.get("tls_handshake_type") or []):
        event_type = _TLS_HELLOS.get(str(handshake))
        if event_type is None:
            continue
        sni = _at(layers, "tls_handshake_extensions_server_name")
        sni = _clean(sni) if sni is not None and event_type == "tls_client_hello" else None
        version = _at(layers, "tls_handshake_version", i)
        label = "ClientHello" if event_type == "tls_client_hello" else "ServerHello"
        add(
            event_type,
            "TLS",
            f"TLS {label}{f' SNI {sni}' if sni else ''}",
            server_name=sni,
            # The handshake field; TLS 1.3 negotiates through an extension.
            legacy_version=version,
        )
