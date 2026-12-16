# User guide

A walkthrough with the demo capture, an invented incident built from code. All
addresses are documentation ranges and all names end in `example.test`.

Install first: [INSTALLATION.md](INSTALLATION.md). The portable archive
includes `demo.pcap`; from source, create it:

```powershell
.\.venv\Scripts\python.exe scripts\make_demo.py D:\demo.pcap
```

## Settings

The **Settings** screen edits `settings.json`: the appearance (dark or light), the data folder, the log level, where
TShark and Zeek are, and the detection thresholds. **Test TShark** and **Test Zeek**
run the program and show its version. **Save** checks every value first; the appearance
changes at once, other changes take effect the next time the application starts. A greyed-out field is set by an
environment variable. A new data folder starts empty: existing cases are not moved.

## Dashboard

The chart shows the packets of one capture of the active case over time (choose it at
the top right). Each bar is one sixtieth of the capture. Under it, every finding spans
the time of its first to last record; click one to open it. The counts above cover
all cases.

## 1. Case and evidence

1. **Cases** > **New case…**, then **Set as active**. Everything else works on
   the active case.
2. **Evidence Manager** > **Import capture…** and choose the demo file. It stays
   where it is; its SHA-256 is recorded. Do not move or rename it afterwards.
3. Select it and choose **Analyze**. TShark and Zeek run, their results are
   linked and the detection rules are applied. Without Zeek you get the TShark
   results only.

## 2. Start with the findings

**Detection Findings** lists four indicators. Each says why it triggered and
what could legitimately explain it.

| Rule | In the demo | Question to ask |
|---|---|---|
| NET-002 | `192.0.2.66` tries 30 ports of the web server | Is this an approved scanner? |
| NET-001 | `192.0.2.10` keeps failing to reach `203.0.113.7:4444` | What on the workstation wants that port? |
| NET-004 | The same host connects to `203.0.113.50:8443` every 30 s | Is it a known update or monitoring agent? |
| NET-003 | Many generated names under `example.test` do not exist | Which program asks for them? |

A finding is a reason to look, not proof of anything.

## 3. Follow the evidence

- Select a finding and choose **Show connections**. From a connection,
  **Show packets** leads to its frames. **Show all** removes the restriction.
- **Packet Explorer**, **Network Connections**, **DNS**, **HTTP** and **TLS**
  have filters; times are UTC.
- **Timeline** puts both engines in one order. The *Link* column says how sure
  the match between them is: `exact`, `strong` or `probabilistic`.

Frames "matched by endpoints and time" are inferred, and the application says so.

## 4. Report

**Reports**: choose the evidence and the formats, optionally add your own
statement, then **Generate report**. Each report gets a new folder under
`<data_dir>\reports\` with a `manifest.json` of file hashes.

- JSON holds the whole timeline; HTML and PDF show the first 200 entries.
- The report names files, not folders, but it does contain addresses and names
  from the capture. Share it accordingly.

To check a file against the manifest:

```powershell
Get-FileHash .\report.pdf -Algorithm SHA256
```

## 5. Audit log

**Audit Log** records imports, verifications, analyses and reports. **Verify
chain** detects changed entries. It is tamper-evident, not tamper-proof.
