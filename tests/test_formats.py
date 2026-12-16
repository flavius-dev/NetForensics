from __future__ import annotations

import io

import pytest

from capture_factory import pcap_bytes, pcapng_bytes
from netforensics.core.errors import MalformedCaptureError, UnsupportedFormatError
from netforensics.core.evidence.formats import detect_capture_format
from netforensics.core.models import CaptureFormat


@pytest.mark.parametrize("order", ["<", ">"])
@pytest.mark.parametrize("nanoseconds", [False, True])
def test_pcap_variants(order: str, nanoseconds: bool) -> None:
    data = pcap_bytes(order, nanoseconds)
    assert detect_capture_format(io.BytesIO(data)) is CaptureFormat.PCAP


@pytest.mark.parametrize("order", ["<", ">"])
def test_pcapng_variants(order: str) -> None:
    assert detect_capture_format(io.BytesIO(pcapng_bytes(order))) is CaptureFormat.PCAPNG


def test_capture_without_packets_is_valid() -> None:
    assert detect_capture_format(io.BytesIO(pcap_bytes(packets=0))) is CaptureFormat.PCAP


def test_truncated_packet_record_is_still_accepted() -> None:
    data = pcap_bytes()[:-10]
    assert detect_capture_format(io.BytesIO(data)) is CaptureFormat.PCAP


@pytest.mark.parametrize(
    "data",
    [b"PK\x03\x04 not a capture", b"\x1f\x8b\x08\x00gzip", b"ab", b"\x34\xcd\xb2\xa1" + bytes(20)],
)
def test_unsupported_content(data: bytes) -> None:
    with pytest.raises(UnsupportedFormatError):
        detect_capture_format(io.BytesIO(data))


def _with(data: bytes, offset: int, replacement: bytes) -> bytes:
    return data[:offset] + replacement + data[offset + len(replacement) :]


@pytest.mark.parametrize(
    "data",
    [
        b"",
        pcap_bytes()[:20],
        _with(pcap_bytes(), 4, b"\x09\x00"),  # version
        pcapng_bytes()[:10],
        pcapng_bytes()[:24],  # block longer than the file
        _with(pcapng_bytes(), 8, b"\x00\x00\x00\x00"),  # byte-order magic
        _with(pcapng_bytes(), 4, b"\x1d\x00\x00\x00"),  # unaligned length
        _with(pcapng_bytes(), 24, b"\x20\x00\x00\x00"),  # trailing length mismatch
        _with(pcapng_bytes(), 12, b"\x02\x00"),  # major version
    ],
)
def test_malformed_headers(data: bytes) -> None:
    with pytest.raises(MalformedCaptureError):
        detect_capture_format(io.BytesIO(data))
