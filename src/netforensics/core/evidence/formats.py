"""PCAP / PCAPNG header validation.

Only the file header (pcap) or the first Section Header Block (pcapng) is
checked. Packet records are not walked, so a capture truncated or damaged
further in is accepted here: it is still evidence, and dissection reports it.
The format is decided by content, never by file extension.
"""

from __future__ import annotations

import os
import struct
from typing import BinaryIO

from netforensics.core.errors import MalformedCaptureError, UnsupportedFormatError
from netforensics.core.models import CaptureFormat

# Classic pcap magic numbers -> struct byte order (microsecond and nanosecond variants).
_PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": "<",
    b"\xa1\xb2\xc3\xd4": ">",
    b"\x4d\x3c\xb2\xa1": "<",
    b"\xa1\xb2\x3c\x4d": ">",
}
_PCAP_HEADER_SIZE = 24

_PCAPNG_BLOCK_TYPE = b"\x0a\x0d\x0d\x0a"
_PCAPNG_BYTE_ORDER = {b"\x4d\x3c\x2b\x1a": "<", b"\x1a\x2b\x3c\x4d": ">"}
_PCAPNG_MIN_BLOCK = 28


def detect_capture_format(stream: BinaryIO) -> CaptureFormat:
    """Validate the header of a seekable binary stream and return its format."""
    size = stream.seek(0, os.SEEK_END)
    stream.seek(0)
    head = stream.read(_PCAP_HEADER_SIZE)

    if not head:
        raise MalformedCaptureError("The file is empty.")
    magic = head[:4]
    if magic in _PCAP_MAGICS:
        _check_pcap(head, _PCAP_MAGICS[magic])
        return CaptureFormat.PCAP
    if magic == _PCAPNG_BLOCK_TYPE:
        _check_pcapng(stream, head, size)
        return CaptureFormat.PCAPNG
    raise UnsupportedFormatError(
        "Not a PCAP or PCAPNG capture (compressed captures must be decompressed first)."
    )


def _check_pcap(head: bytes, order: str) -> None:
    if len(head) < _PCAP_HEADER_SIZE:
        raise MalformedCaptureError("The PCAP file header is truncated.")
    major, minor = struct.unpack_from(f"{order}HH", head, 4)
    if major != 2 or minor > 4:
        raise MalformedCaptureError(f"Unsupported PCAP version {major}.{minor}.")


def _check_pcapng(stream: BinaryIO, head: bytes, size: int) -> None:
    truncated = MalformedCaptureError("The PCAPNG section header block is truncated.")
    if len(head) < 16:
        raise truncated
    order = _PCAPNG_BYTE_ORDER.get(head[8:12])
    if order is None:
        raise MalformedCaptureError("The PCAPNG byte-order magic is invalid.")
    (length,) = struct.unpack_from(f"{order}I", head, 4)
    (major,) = struct.unpack_from(f"{order}H", head, 12)
    if length < _PCAPNG_MIN_BLOCK or length % 4:
        raise MalformedCaptureError(f"Invalid PCAPNG section header length {length}.")
    if length > size:
        raise truncated
    stream.seek(length - 4)
    if stream.read(4) != head[4:8]:
        raise MalformedCaptureError("The PCAPNG section header lengths do not match.")
    if major != 1:
        raise MalformedCaptureError(f"Unsupported PCAPNG major version {major}.")
