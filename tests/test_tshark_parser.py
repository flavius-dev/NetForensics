from __future__ import annotations

import json

import pytest

from netforensics.core.engines.redaction import OMITTED_INFO, redact_info, redact_url
from netforensics.core.engines.tshark_parser import parse_line
from netforensics.core.errors import ToolError


def line(**layers: object) -> str:
    base: dict[str, object] = {"frame_number": "1", "frame_time_epoch": "1700000000.000000007"}
    base.update(layers)
    return json.dumps({"layers": {k: v if isinstance(v, list) else [v] for k, v in base.items()}})


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("/index.html", "/index.html"),
        ("/p?user=bob&token=abc", "/p?user=***&token=***"),
        ("/p?abc123&x=", "/p?***&x=***"),
        ("/p?a=1#access_token=zz", "/p?a=***#***"),
        ("/p#secret", "/p#***"),
        ("http://bob:pw@h.test/x", "http://***@h.test/x"),
        ("/p?next=http://a.test/?k=v", "/p?next=***"),
    ],
)
def test_redact_url(url: str, expected: str) -> None:
    assert redact_url(url) == expected


@pytest.mark.parametrize(
    "info",
    [
        "GET /p?user=bob&token=SECRET HTTP/1.1 ",
        "GET /p?q=a SECRET HTTP/1.1 ",  # malformed target containing a space
        "GET /a?k=SECRET HTTP/1.1 , GET /b?k=SECRET HTTP/1.1 ",
        "HEADERS[1]: GET /p?token=SECRET",
    ],
)
def test_http_summaries_hide_values(info: str) -> None:
    assert "SECRET" not in redact_info(info, "HTTP", is_http=True)


def test_credential_protocol_summaries_are_omitted() -> None:
    for protocol in ("FTP", "FTP-DATA", "POP", "IMAP", "SMTP", "TELNET"):
        assert redact_info("Request: PASS hunter2", protocol, False) == OMITTED_INFO


def test_other_summaries_keep_question_marks() -> None:
    info = "Who has 192.0.2.1? Tell 192.0.2.2"
    assert redact_info(info, "ARP", False) == info


def test_index_lines_are_skipped() -> None:
    assert parse_line('{"index":{"_index":"packets-2023-11-15"}}') is None


@pytest.mark.parametrize(
    "text",
    [
        "garbage",
        "[1]",
        "{}",
        '{"layers":{}}',
        line(frame_number="x"),
        line(frame_time_epoch="Nov 14, 2023"),
    ],
)
def test_unusable_output_is_an_error(text: str) -> None:
    with pytest.raises(ToolError):
        parse_line(text)


def test_missing_fields_become_none() -> None:
    packet, events = parse_line(line())
    assert packet.ts_ns == 1_700_000_000_000_000_007
    assert (packet.src_ip, packet.src_port, packet.protocol, packet.info) == (None,) * 4
    assert events == []


def test_control_characters_and_long_values_are_contained() -> None:
    packet, events = parse_line(
        line(dns_qry_name="a\x07b" + "c" * 5000, _ws_col_info="x\x1b[31m\ry")
    )
    assert packet.info == "x\\x1b[31m\\x0dy"
    assert "\x07" not in events[0].description
    assert len(json.loads(events[0].details_json)["name"]) < 2100


def test_icmp_error_uses_outer_addresses_and_no_quoted_ports() -> None:
    packet, events = parse_line(
        line(
            frame_protocols="eth:ethertype:ip:icmp:ip:udp:dns",
            ip_src=["203.0.113.1", "192.0.2.10"],
            ip_dst=["192.0.2.10", "198.51.100.20"],
            udp_srcport="50000",
            udp_dstport="53",
            dns_qry_name="quoted.test",
            icmp_type="3",
            icmp_code="3",
        )
    )
    assert (packet.src_ip, packet.dst_ip) == ("203.0.113.1", "192.0.2.10")
    assert packet.src_port is None and packet.dst_port is None
    assert [e.event_type for e in events] == ["icmp"]


def test_tunnel_pairs_inner_addresses_with_inner_ports() -> None:
    packet, _ = parse_line(
        line(
            frame_protocols="eth:ethertype:ip:udp:vxlan:eth:ethertype:ip:tcp",
            ip_src=["203.0.113.1", "192.0.2.10"],
            ip_dst=["203.0.113.2", "198.51.100.20"],
            udp_srcport="4789",
            udp_dstport="4789",
            tcp_srcport="1000",
            tcp_dstport="80",
        )
    )
    assert (packet.src_ip, packet.src_port, packet.dst_port) == ("192.0.2.10", 1000, 80)


def test_response_does_not_claim_the_request_uri() -> None:
    _, events = parse_line(line(http_response_code="404", http_request_uri="/p?k=v"))
    assert [e.event_type for e in events] == ["http_response"]
    assert "/p" not in events[0].details_json + events[0].description


@pytest.mark.parametrize("flag", ["True", "1"])
def test_dns_response_flag_forms(flag: str) -> None:
    _, events = parse_line(line(dns_qry_name="a.test", dns_flags_response=flag))
    assert events[0].event_type == "dns_response"
