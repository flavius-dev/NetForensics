"""Stand-in for Zeek: writes synthetic JSON logs into the working directory.

Run as ``python fake_zeek.py <behaviour> [zeek arguments]``.
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path


def _record(uid: str, proto: str, port: int, ts: float, **extra: object) -> dict[str, object]:
    return {
        "ts": ts,
        "uid": uid,
        "id.orig_h": "192.0.2.10",
        "id.orig_p": 40000,
        "id.resp_h": "198.51.100.20",
        "id.resp_p": port,
        "proto": proto,
        **extra,
    }


LOGS = {
    "conn": [
        _record("C1", "udp", 53, 1700000000.000001, service="dns", duration=0.5, orig_bytes=30),
        _record("C2", "icmp", 3, 1700000000.5),
    ],
    "dns": [_record("C1", "udp", 53, 1700000000.000001, query="example.test", qtype_name="A")],
    "http": [
        _record(
            "C9",
            "tcp",
            80,
            1700000001.0,
            method="GET",
            uri="/p?k=SECRET",
            referrer="http://u:SECRET@ref.test/?s=SECRET",
            username="<problem-decoding> (Basic SECRET)",
            password="SECRET",
            cookie_vars=["SECRET"],
        )
    ],
}


def main() -> int:
    behaviour, arguments = sys.argv[1], sys.argv[2:]
    if "--version" in arguments:
        print(f"zeek version {'5.0.0' if behaviour == 'old' else '9.0.2'}")
        return 0
    if behaviour == "hang":
        time.sleep(60)
    for name, records in LOGS.items():
        text = "".join(json.dumps(record) + "\n" for record in records)
        if behaviour == "crash" and name == "http":
            text = text[:20]  # half-written when the process died
        Path(f"{name}.log").write_text(text, encoding="utf-8")
    if behaviour == "crash":
        print("synthetic failure", file=sys.stderr)
        return 1
    if behaviour == "garbage":
        Path("conn.log").write_text("not json\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
