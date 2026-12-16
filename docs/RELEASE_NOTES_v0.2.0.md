# NetForensics v0.2.0

A new look and a Settings screen. It is early software, not a certified forensic
tool.

## What is new

- **Dark and light themes**, chosen in Settings. Reports keep a light style for
  printing.
- **Dashboard chart:** packets over time, with every finding marked where it
  happened. Click a finding to open it.
- **Settings screen:** tool paths with a test button, data folder, detection
  thresholds and appearance, without editing `settings.json` by hand.
- Sidebar with icons, coloured badges, empty screens that say what to do, and an
  application icon.

The analysis, the detection rules and the report formats are unchanged. The
database format is the same as in v0.1.0, so both versions open the same data.

## Install

1. Install Wireshark, and optionally Zeek in WSL2 (`docs/INSTALLATION.md`).
2. Check the archive against the `.sha256` file:
   `Get-FileHash .\NetForensics-0.2.0-windows-x64.zip -Algorithm SHA256`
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
- A settings file that names a `theme` is reported as an unknown key by v0.1.0
  and otherwise ignored by it.
- More limitations are listed in `docs/ROADMAP.md` in the source repository.
