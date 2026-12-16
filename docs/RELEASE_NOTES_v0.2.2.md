# NetForensics v0.2.2

One fix, found while testing the detection rules on public captures. It is early
software, not a certified forensic tool.

## Fixed

- **Zeek analysis could fail on captures whose clock starts near 1970**, for
  example when the recording machine wrote relative times. One such timestamp
  stopped the whole Zeek run, so there were no connections or protocol events.
  Times are now rounded to the nearest nanosecond and the original text is kept.

## Also

`docs/EVALUATION.md` in the source repository shows what the detection rules found
on nine public captures, including two false alarms on ordinary DNS traffic. The
rules themselves are unchanged.

## If you come from v0.2.x

Your cases and data open unchanged. If a Zeek analysis failed with "Unexpected
timestamp in engine output", run **Analyze** on that evidence again.

## Install

1. Install Wireshark, and optionally Zeek in WSL2 (`docs/INSTALLATION.md`).
2. Check the archive against the `.sha256` file:
   `Get-FileHash .\NetForensics-0.2.2-windows-x64.zip -Algorithm SHA256`
3. Unpack it and run `NetForensics.exe`.
4. To try it, import `demo.pcap` and follow `docs/USER_GUIDE.md`.

## Know before you use it

- The program is **not signed**; Windows SmartScreen will warn.
- Tested on one Windows 11 computer. Linux is untested and has no package.
- Detection thresholds are not validated. A finding is a reason to look, not
  proof.
- The database and reports are not encrypted.
- Large captures are slow and need disk space: 200,000 packets take about a
  minute and 210 MB.
- More limitations are listed in `docs/ROADMAP.md` in the source repository.
