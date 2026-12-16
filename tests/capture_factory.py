"""Synthetic capture files built byte by byte; no real traffic.

``pcap_bytes``/``pcapng_bytes`` are header-level fixtures. The frame builders
below produce dissectable Ethernet/IP traffic using documentation addresses
(RFC 5737 / RFC 3849). Checksums are left at zero.
"""

from __future__ import annotations

import ipaddress
import struct

_FAKE_FRAME = bytes(range(60))

CLIENT = "192.0.2.10"
SERVER = "198.51.100.20"
CLIENT6 = "2001:db8::10"
SERVER6 = "2001:db8::20"
BASE_TIME_S = 1_700_000_000

SYN, SYN_ACK, ACK, PSH_ACK, FIN_ACK, RST = 0x02, 0x12, 0x10, 0x18, 0x11, 0x04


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


def capture_of(*frames: bytes) -> bytes:
    """A nanosecond pcap with one frame every millisecond from ``BASE_TIME_S``."""
    data = struct.pack("<IHHiIII", 0xA1B23C4D, 2, 4, 0, 0, 65535, 1)
    for index, frame in enumerate(frames):
        seconds, millis = divmod(index, 1000)
        data += struct.pack(
            "<IIII", BASE_TIME_S + seconds, millis * 1_000_000 + 7, len(frame), len(frame)
        )
        data += frame
    return data


def _ethernet(payload: bytes, ethertype: int) -> bytes:
    return bytes.fromhex("020000000002020000000001") + struct.pack("!H", ethertype) + payload


def _ip(protocol: int, payload: bytes, src: str, dst: str) -> bytes:
    source, target = ipaddress.ip_address(src), ipaddress.ip_address(dst)
    if source.version == 6:
        header = struct.pack("!IHBB", 0x60000000, len(payload), protocol, 64)
        return _ethernet(header + source.packed + target.packed + payload, 0x86DD)
    header = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(payload), 1, 0, 64, protocol, 0)
    return _ethernet(header + source.packed + target.packed + payload, 0x0800)


def tcp(
    sport: int,
    dport: int,
    flags: int = SYN,
    payload: bytes = b"",
    src: str = CLIENT,
    dst: str = SERVER,
    seq: int = 1,
) -> bytes:
    header = struct.pack("!HHIIBBHHH", sport, dport, seq, 1, 5 << 4, flags, 8192, 0, 0)
    return _ip(6, header + payload, src, dst)


def udp(sport: int, dport: int, payload: bytes, src: str = CLIENT, dst: str = SERVER) -> bytes:
    header = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0)
    return _ip(17, header + payload, src, dst)


def icmp_echo(src: str = CLIENT, dst: str = SERVER) -> bytes:
    return _ip(1, struct.pack("!BBHHH", 8, 0, 0, 1, 1) + b"ping", src, dst)


def _dns_name(name: bytes) -> bytes:
    return b"".join(bytes([len(label)]) + label for label in name.split(b".")) + b"\x00"


def dns_query(name: bytes = b"example.test", qtype: int = 1, txid: int = 0x1234) -> bytes:
    message = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    message += _dns_name(name) + struct.pack("!HH", qtype, 1)
    return udp(50000, 53, message)


def dns_response(name: bytes = b"example.test", rcode: int = 0, txid: int = 0x1234) -> bytes:
    answers = 0 if rcode else 1
    message = struct.pack("!HHHHHH", txid, 0x8180 | rcode, 1, answers, 0, 0)
    message += _dns_name(name) + struct.pack("!HH", 1, 1)
    if answers:
        message += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4)
        message += ipaddress.ip_address(SERVER).packed
    return udp(53, 50000, message, src=SERVER, dst=CLIENT)


def http_request(
    uri: bytes = b"/index.html", host: bytes = b"example.test", method: bytes = b"GET"
) -> bytes:
    payload = method + b" " + uri + b" HTTP/1.1\r\nHost: " + host + b"\r\n\r\n"
    return tcp(50001, 80, PSH_ACK, payload)


def http_response(code: int = 200) -> bytes:
    payload = f"HTTP/1.1 {code} OK\r\nContent-Length: 0\r\n\r\n".encode()
    return tcp(80, 50001, PSH_ACK, payload, src=SERVER, dst=CLIENT)


def tls_client_hello(server_name: bytes = b"secure.example.test") -> bytes:
    entry = b"\x00" + struct.pack("!H", len(server_name)) + server_name
    sni = struct.pack("!HHH", 0, len(entry) + 2, len(entry)) + entry
    body = struct.pack("!H", 0x0303) + bytes(32) + b"\x00"
    body += struct.pack("!HH", 2, 0x1301) + b"\x01\x00"
    body += struct.pack("!H", len(sni)) + sni
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    record = struct.pack("!BHH", 22, 0x0301, len(handshake)) + handshake
    return tcp(50002, 443, PSH_ACK, record)


def tcp_exchange(sport: int, dport: int, request: bytes, response: bytes) -> list[bytes]:
    """A complete connection: handshake, one request, one response, both FINs."""

    def segment(from_client: bool, flags: int, payload: bytes, seq: int, ack: int) -> bytes:
        if from_client:
            frame = tcp(sport, dport, flags, payload, seq=seq)
        else:
            frame = tcp(dport, sport, flags, payload, src=SERVER, dst=CLIENT, seq=seq)
        # Acknowledgement number: Ethernet 14 + IPv4 20 + offset 8.
        return frame[:42] + struct.pack("!I", ack) + frame[46:]

    after_request, after_response = 101 + len(request), 501 + len(response)
    return [
        segment(True, SYN, b"", 100, 0),
        segment(False, SYN_ACK, b"", 500, 101),
        segment(True, ACK, b"", 101, 501),
        segment(True, PSH_ACK, request, 101, 501),
        segment(False, PSH_ACK, response, 501, after_request),
        segment(True, FIN_ACK, b"", after_request, after_response),
        segment(False, FIN_ACK, b"", after_response, after_request + 1),
        segment(True, ACK, b"", after_request + 1, after_response + 1),
    ]


def pcapng_of(pcap: bytes) -> bytes:
    """Rewrite a little-endian nanosecond pcap from ``capture_of`` as pcapng."""
    section = struct.pack("<IIIHHqI", 0x0A0D0D0A, 28, 0x1A2B3C4D, 1, 0, -1, 28)
    # One Ethernet interface with nanosecond resolution (if_tsresol = 9).
    options = struct.pack("<HHB3xHH", 9, 1, 9, 0, 0)
    interface = struct.pack("<IIHHI", 1, 32, 1, 0, 65535) + options + struct.pack("<I", 32)
    blocks, offset = [section, interface], 24
    while offset < len(pcap):
        seconds, nanos, length, _ = struct.unpack_from("<IIII", pcap, offset)
        frame = pcap[offset + 16 : offset + 16 + length]
        offset += 16 + length
        padded = frame + bytes(-length % 4)
        total = 32 + len(padded)
        stamp = seconds * 1_000_000_000 + nanos
        header = struct.pack(
            "<IIIIIII", 6, total, 0, stamp >> 32, stamp & 0xFFFFFFFF, length, length
        )
        blocks.append(header + padded + struct.pack("<I", total))
    return b"".join(blocks)
