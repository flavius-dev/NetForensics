# Evaluation of the detection rules on public captures

The rules were run on nine public captures whose content is described by the
people who made them. This is a small sanity check, not a measurement of
accuracy: it does not support a detection rate or a false positive rate.

## Method

- Rules as released in v0.2.1, default thresholds, no tuning before or after.
- What should fire was written down from each source's description before the
  first run (`CAPTURES` in [`scripts/evaluate.py`](../scripts/evaluate.py)).
- Each capture is analyzed with TShark 5.0.0 and Zeek 9.0.2 in a temporary data
  folder. The script checks the SHA-256 of every file first.

## Results (first run, 2026-12-17)

| Capture | Content | Packets | Connections | Expected | Found |
|---|---|---|---|---|---|
| `2015-03-24_capture1-only-dns.pcap` | Normal home network, DNS only | 5,966 | 1,796 | none | NET-003 |
| `2013-10-21_capture-1-only-dns.pcap` | Normal university notebook, DNS only | 1,720 | 854 | none | NET-003 |
| `2017-07-03_capture-win2.pcap` | Normal: one visit to a bank site | 949 | 57 | none | none (Zeek failed, see below) |
| `nmap_standard_scan` | Default port scan | 2,004 | 2,000 | NET-002 | NET-002, NET-005 |
| `nmap_OS_scan` | OS scan, ports filtered | 2,056 | 2,011 | NET-002 | NET-002, NET-005 |
| `nmap_OS_scan_succesful` | OS scan | 2,052 | 2,013 | NET-002 | NET-002, NET-005 |
| `nmap_ACK_scan_on_port_80` | ACK scan of one port | 6 | 2 | none | none |
| `nmap_ACK_scan_on_port_80_2` | Spoofed ACK scan of one port | 20 | 3 | none | none |
| `nmap_zombie_scan` | Idle scan of one port | 42 | 15 | none | NET-001 |

## Reading the results

- **Port scans:** NET-002 fired on all three captures that scan many ports.
- **Normal DNS traffic:** NET-003 fired on two of the three normal captures.
  These are false alarms in the sense that nothing malicious is described:
  - home network: up to 136 lookups from one host within 60 s (threshold 100);
  - notebook: 34 different names under `stackexchange.com` within the window
    (threshold 30), and four queries with a label over 50 characters (the
    longest has 53).
- **NET-005 on the scans:** about 2,000 connections within 60 s. The statement
  is true and the rule behaves as designed; the expectation listed only NET-002.
- **NET-001 on the idle scan:** 13 failed TCP attempts from one host to one port
  within 60 s (threshold 10). Again the statement is true, but the expectation
  did not foresee it.

The expectations were not rewritten after seeing the results.

## Defect found

Zeek's analysis of `2017-07-03_capture-win2.pcap` failed with
`Unexpected timestamp in engine output: '77.99504400000001'`. The packet times
of this capture start a few seconds after 1970. Zeek then writes some of them
with more than the nine decimals that NetForensics accepts, and one such record
in `ssl.log` rejects the whole Zeek run. TShark's results were kept, and the
failure was reported, but that run had no connections or protocol events from
Zeek. A trial with the extra decimals rounded away gave no findings for this
capture.

Fixed after this run: such times are now rounded to the nearest nanosecond, and
the original text is kept. The table above is the run made before the fix.

## Limits

- The captures are small and date from 2013 to 2017, before encrypted DNS was
  common.
- NET-001, NET-004 and NET-005 have no capture here made to contain what they
  look for, so they are practically not evaluated.
- "Normal" is the authors' description; no packet was labelled individually.
- Larger labelled sets (CIC-IDS2017, CTU-13) were not used: several gigabytes
  per day with a registration form, or live malware traffic.

## Reproducing

The captures are not included in this repository. Download them, keep the
folders below, and run:

```powershell
.\.venv\Scripts\python.exe scripts\evaluate.py D:\NetForensicsData\eval
```

| Folder | Source |
|---|---|
| `normal4/` | <https://mcfp.felk.cvut.cz/publicDatasets/CTU-Normal-4-only-DNS/> |
| `normal6/` | <https://mcfp.felk.cvut.cz/publicDatasets/CTU-Normal-6-filtered/> |
| `normal13/` | <https://mcfp.felk.cvut.cz/publicDatasets/CTU-Normal-13/> |
| `nmap/extracted/` | `NMap-Captures.zip` from <https://wiki.wireshark.org/SampleCaptures> |

The three normal captures come from the Stratosphere project: Garcia,
Sebastian. Malware Capture Facility Project. Retrieved from
<https://stratosphereips.org>. The Wireshark wiki states no license for the
nmap captures; only the numbers measured on them are published here.
