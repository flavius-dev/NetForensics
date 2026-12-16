"""Stand-in for the TShark executable, so failures can be provoked on purpose.

Run as ``python fake_tshark.py <behaviour> [tshark arguments]``.
"""

from __future__ import annotations

import json
import sys
import time


def packet_line(number: int) -> str:
    layers = {
        "frame_number": [str(number)],
        "frame_time_epoch": [f"1700000000.{number:09d}"],
        "frame_len": ["60"],
    }
    return json.dumps({"layers": layers})


def main() -> int:
    behaviour, arguments = sys.argv[1], sys.argv[2:]
    if "--version" in arguments:
        version = "3.6.0" if behaviour == "old" else "5.0.0"
        print(f"TShark (Wireshark) {version} (synthetic)")
        return 0
    if behaviour == "garbage":
        print("not json", flush=True)
        return 0
    for number in range(1, 4):
        print(packet_line(number), flush=True)
    if behaviour == "hang":
        time.sleep(60)
    if behaviour == "crash":
        print("synthetic failure", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
