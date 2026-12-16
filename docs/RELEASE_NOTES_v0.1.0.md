# NetForensics v0.1.0

First release: offline network forensics for PCAP and PCAPNG files on Windows.
It is early software, not a certified forensic tool.

## What it does

- Cases, evidence import with SHA-256 and verification, hash-chained audit log.
- Analysis with TShark and Zeek, linked with a stated level of certainty.
- Packet, connection, DNS, HTTP, TLS and timeline views with filters and jumps
  to the supporting records.
- Five explainable detection rules (NET-001 to NET-005).
- HTML, JSON and PDF reports with an evidence manifest.

## Install

1. Install Wireshark, and optionally Zeek in WSL2 (`docs/INSTALLATION.md`).
2. Check the archive against the `.sha256` file:
   `Get-FileHash .\NetForensics-0.1.0-windows-x64.zip -Algorithm SHA256`
3. Unpack it and run `NetForensics.exe`.
4. To try it, import `demo.pcap` and follow `docs/USER_GUIDE.md`.

## Know before you use it

- The program is **not signed**; Windows SmartScreen will warn.
- Tested on one Windows 11 computer. Linux is untested and has no package.
- Detection thresholds are not validated on real traffic. A finding is a reason
  to look, not proof.
- The database and reports are not encrypted.
- Large captures are slow and need disk space: 200,000 packets take about a
  minute and 210 MB.
- More limitations are listed in `docs/ROADMAP.md` in the source repository.
