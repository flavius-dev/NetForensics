"""Write the demo capture: a small invented incident, built byte by byte.

Every address is from a documentation range and every name ends in
``example.test``; no real traffic is involved. The output is always the same.

    python scripts/make_demo.py demo.pcap
"""

from __future__ import annotations

import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests"))

import capture_factory as cf

WORKSTATION = cf.CLIENT
WEB_SERVER = cf.SERVER
SCANNER = "192.0.2.66"
DEAD_HOST = "203.0.113.7"
BEACON_HOST = "203.0.113.50"
START_S = cf.BASE_TIME_S

Timed = list[tuple[float, bytes]]


def _exchange(at: float, sport: int, dport: int, request: bytes, response: bytes) -> Timed:
    frames = cf.tcp_exchange(sport, dport, request, response)
    return [(at + index * 0.002, frame) for index, frame in enumerate(frames)]


def _lookup(at: float, name: bytes, txid: int, rcode: int = 0) -> Timed:
    return [
        (at, cf.dns_query(name, txid=txid)),
        (at + 0.004, cf.dns_response(name, rcode=rcode, txid=txid)),
    ]


def browsing() -> Timed:
    """Ordinary work: lookups, pages and one TLS handshake."""
    frames: Timed = []
    sites = (b"intranet", b"updates", b"mail", b"files", b"wiki", b"news")
    for index, site in enumerate(sites):
        name = site + b".example.test"
        at = index * 7.0
        request = b"GET /?session=demo HTTP/1.1\r\nHost: " + name + b"\r\n\r\n"
        frames += _lookup(at, name, 100 + index)
        frames += _exchange(
            at + 0.05, 41000 + index, 80, request, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
        )
    frames.append((45.0, cf.tls_client_hello(b"secure.example.test")))
    frames.append((46.0, cf.icmp_echo()))
    return frames


def port_scan() -> Timed:
    """Another host tries many ports of the web server (NET-002)."""
    frames: Timed = []
    for index in range(30):
        at = 60 + index * 0.3
        sport, dport = 52000 + index, 20 + index
        frames.append((at, cf.tcp(sport, dport, src=SCANNER, dst=WEB_SERVER)))
        reply = cf.tcp(dport, sport, cf.RST | cf.ACK, src=WEB_SERVER, dst=SCANNER)
        frames.append((at + 0.001, reply))
    return frames


def failed_attempts() -> Timed:
    """The workstation keeps trying a port that never answers (NET-001)."""
    return [(90 + i * 3.0, cf.tcp(43000 + i, 4444, dst=DEAD_HOST)) for i in range(15)]


def beacon() -> Timed:
    """A connection to the same place every 30 seconds (NET-004)."""
    frames: Timed = []
    for index in range(12):
        at = 100 + index * 30.0
        sport = 44000 + index
        frames += [
            (at, cf.tcp(sport, 8443, cf.SYN, dst=BEACON_HOST, seq=100)),
            (at + 0.02, cf.tcp(8443, sport, cf.SYN_ACK, src=BEACON_HOST, dst=WORKSTATION, seq=500)),
            (at + 0.04, cf.tcp(sport, 8443, cf.PSH_ACK, b"ping", dst=BEACON_HOST, seq=101)),
            (at + 0.06, cf.tcp(sport, 8443, cf.FIN_ACK, dst=BEACON_HOST, seq=105)),
            (at + 0.08, cf.tcp(8443, sport, cf.FIN_ACK, src=BEACON_HOST, dst=WORKSTATION, seq=501)),
        ]
    return frames


def odd_names() -> Timed:
    """Many generated subdomains that do not exist (NET-003)."""
    frames: Timed = []
    for index in range(40):
        name = f"{index:02d}{'k7q2' * 3}.sync.example.test".encode()
        frames += _lookup(200 + index * 0.5, name, 500 + index, rcode=3)
    return frames


def demo_capture() -> bytes:
    frames = browsing() + port_scan() + failed_attempts() + beacon() + odd_names()
    data = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for at, frame in sorted(frames, key=lambda item: item[0]):
        seconds, micros = divmod(round(at * 1_000_000), 1_000_000)
        data += struct.pack("<IIII", START_S + seconds, micros, len(frame), len(frame)) + frame
    return data


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: python scripts/make_demo.py OUTPUT.pcap")
    Path(sys.argv[1]).write_bytes(demo_capture())
