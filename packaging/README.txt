NetForensics - offline network forensics for PCAP/PCAPNG files
==============================================================

Pre-release software. Not a certified forensic tool.

Start:      NetForensics.exe
Windows may warn that the publisher is unknown: the program is not signed.
Compare the SHA-256 of the archive with the published one before running it.

Needed in addition (not included):
  - Wireshark, for TShark
  - optionally Zeek inside WSL2
See docs\INSTALLATION.md.

Try it:     import demo.pcap and follow docs\USER_GUIDE.md.
            demo.pcap is generated test traffic, not a real capture.

Data is kept in %LOCALAPPDATA%\NetForensics unless settings.json in
%APPDATA%\NetForensics names another folder.

Licenses:   LICENSE, THIRD_PARTY.md and the licenses folder.
