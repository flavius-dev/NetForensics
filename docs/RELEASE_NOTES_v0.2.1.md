# NetForensics v0.2.1

Two fixes found on real traffic. It is early software, not a certified forensic
tool.

## Fixed

- **Fewer false alarms from DNS rate (NET-003, rule version 2).** Browsers ask
  for the address and HTTPS records of a name at the same time, which was counted
  twice and could flag ordinary browsing. Such queries within a second now count
  as one lookup, and multicast `.local` names are not counted. Asking for the
  same record type again still counts.
- The label of a finding that spans the whole dashboard chart was cut off.

## If you come from v0.2.0

Your cases and data open unchanged. Findings made earlier stay as they were until
you press **Run detection** in Detection Findings; no new analysis is needed.

## Install

1. Install Wireshark, and optionally Zeek in WSL2 (`docs/INSTALLATION.md`).
2. Check the archive against the `.sha256` file:
   `Get-FileHash .\NetForensics-0.2.1-windows-x64.zip -Algorithm SHA256`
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
