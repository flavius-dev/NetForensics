"""Synthetic capture files: hand-built headers and dummy bytes, no real traffic."""

from __future__ import annotations

import struct

_FAKE_FRAME = bytes(range(60))


def pcap_bytes(order: str = "<", nanoseconds: bool = False, packets: int = 1) -> bytes:
    magic = 0xA1B23C4D if nanoseconds else 0xA1B2C3D4
    data = struct.pack(f"{order}IHHiIII", magic, 2, 4, 0, 0, 65535, 1)
    for index in range(packets):
        data += struct.pack(f"{order}IIII", index, 0, len(_FAKE_FRAME), len(_FAKE_FRAME))
        data += _FAKE_FRAME
    return data


def pcapng_bytes(order: str = "<") -> bytes:
    """A section header block followed by one interface description block."""
    section = struct.pack(f"{order}IIIHHqI", 0x0A0D0D0A, 28, 0x1A2B3C4D, 1, 0, -1, 28)
    interface = struct.pack(f"{order}IIHHII", 1, 20, 1, 0, 65535, 20)
    return section + interface
